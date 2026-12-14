"""E2E conversion, key-wrap, and op-payload encryption tests."""
import base64
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from agents_wire._keys import b64url_decode, b64url_encode, did_from_secret, ed25519_public_from_seed
from agents_wire.crypto import (
    KEYWRAP_SCHEMA,
    OP_E2E_SCHEMA,
    decrypt_op_payload,
    ed25519_pub_to_x25519,
    ed25519_seed_to_x25519,
    encrypt_op_payload,
    generate_plane_key,
    unwrap_plane_key,
    wrap_plane_key,
)
from agents_wire.errors import CryptoError, WireError

ALICE_SEED = bytes(range(32))
BOB_SEED = bytes(range(32, 64))
ALICE_DID = did_from_secret(ALICE_SEED)
BOB_DID = did_from_secret(BOB_SEED)


def ed_public(seed):
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def x_public(x_private):
    return X25519PrivateKey.from_private_bytes(x_private).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def flip_b64_byte(value, byte_index=0):
    raw = bytearray(b64url_decode(value, CryptoError, "test"))
    raw[byte_index] ^= 1
    return b64url_encode(bytes(raw))


def mutate_b64_text(value):
    return ("B" if value[0] == "A" else "A") + value[1:]


def wrap(key=b"k" * 32, **overrides):
    kwargs = {"plane_id": "ws-alpha", "key_gen": 1}
    kwargs.update(overrides)
    return wrap_plane_key(key, ALICE_DID, **kwargs)


def sealed_op(key=b"p" * 32, payload=None, **overrides):
    kwargs = {"plane_id": "ws-alpha", "op_ord": 7, "signer_did": ALICE_DID, "key_gen": 1}
    kwargs.update(overrides)
    return encrypt_op_payload(key, payload if payload is not None else {"text": "hello", "n": 1}, **kwargs)


class X25519ConversionTests(unittest.TestCase):
    def test_seed_clamping_profile(self):
        x = ed25519_seed_to_x25519(ALICE_SEED)
        self.assertEqual(len(x), 32)
        self.assertEqual(x[0] & 7, 0)
        self.assertEqual(x[31] & 0x80, 0)
        self.assertEqual(x[31] & 0x40, 0x40)

    def test_public_conversion_matches_private_conversion(self):
        for seed in (ALICE_SEED, BOB_SEED):
            with self.subTest(seed=seed.hex()):
                x_private = ed25519_seed_to_x25519(seed)
                converted_public = ed25519_pub_to_x25519(ed_public(seed))
                self.assertEqual(converted_public, x_public(x_private))

    def test_diffie_hellman_symmetry_cross_verifies_conversion(self):
        a_x = ed25519_seed_to_x25519(ALICE_SEED)
        b_x = ed25519_seed_to_x25519(BOB_SEED)
        a_pub = ed25519_pub_to_x25519(ed_public(ALICE_SEED))
        b_pub = ed25519_pub_to_x25519(ed_public(BOB_SEED))
        ab = X25519PrivateKey.from_private_bytes(a_x).exchange(X25519PublicKey.from_public_bytes(b_pub))
        ba = X25519PrivateKey.from_private_bytes(b_x).exchange(X25519PublicKey.from_public_bytes(a_pub))
        self.assertEqual(ab, ba)

    def test_identity_low_order_noncanonical_and_corrupt_points_refused(self):
        for raw in (
            bytes(32),
            bytes([1]) + bytes(31),
            bytes(31) + b"\x80",
            b"\xff" * 32,
            b"short",
        ):
            with self.subTest(raw=raw.hex()):
                with self.assertRaises(CryptoError):
                    ed25519_pub_to_x25519(raw)
        with self.assertRaises(CryptoError):
            ed25519_seed_to_x25519(b"short")


class KeyWrapTests(unittest.TestCase):
    def test_round_trip_seed_and_libsodium_secret(self):
        key = generate_plane_key()
        row = wrap(key)
        self.assertEqual(row["schema"], KEYWRAP_SCHEMA)
        self.assertEqual(unwrap_plane_key(row, ALICE_SEED, expected_plane_id="ws-alpha"), key)
        sodium_secret = ALICE_SEED + ed25519_public_from_seed(ALICE_SEED)
        self.assertEqual(unwrap_plane_key(row, sodium_secret, expected_plane_id="ws-alpha"), key)

    def test_generate_plane_key_shape_and_unique(self):
        one = generate_plane_key()
        two = generate_plane_key()
        self.assertEqual(len(one), 32)
        self.assertNotEqual(one, two)

    def test_wrong_key_plane_schema_and_shape_refused(self):
        key = b"k" * 32
        row = wrap(key)
        cases = [
            ("wrong recipient key", row, BOB_SEED, "ws-alpha"),
            ("wrong plane expectation", row, ALICE_SEED, "ws-beta"),
            ("bad schema", dict(row, schema="other"), ALICE_SEED, "ws-alpha"),
            ("bad key gen", dict(row, key_gen=0), ALICE_SEED, "ws-alpha"),
            ("bad recipient", dict(row, recipient_did="did:web:x"), ALICE_SEED, "ws-alpha"),
            ("unknown key", dict(row, extra=1), ALICE_SEED, "ws-alpha"),
        ]
        for name, bad, secret, plane in cases:
            with self.subTest(name=name):
                with self.assertRaises(CryptoError):
                    unwrap_plane_key(bad, secret, expected_plane_id=plane)
        for key_name in set(row):
            bad = dict(row)
            del bad[key_name]
            with self.subTest(name=f"missing {key_name}"):
                with self.assertRaises(CryptoError):
                    unwrap_plane_key(bad, ALICE_SEED)

    def test_tampered_wrap_fields_fail_closed(self):
        key = b"k" * 32
        row = wrap(key, key_gen=2)
        cases = [
            ("epk bit flip", dict(row, epk=flip_b64_byte(row["epk"]))),
            ("nonce bit flip", dict(row, nonce=flip_b64_byte(row["nonce"]))),
            ("ct one bit flip", dict(row, ct=flip_b64_byte(row["ct"]))),
            ("key generation AAD swap", dict(row, key_gen=3)),
            ("plane AAD swap", dict(row, plane_id="ws-beta")),
        ]
        for name, bad in cases:
            with self.subTest(name=name):
                with self.assertRaises(CryptoError):
                    unwrap_plane_key(bad, ALICE_SEED, expected_plane_id=bad["plane_id"])

    def test_wrap_input_validation(self):
        with self.assertRaises(CryptoError):
            wrap_plane_key(b"short", ALICE_DID, plane_id="ws")
        with self.assertRaises(CryptoError):
            wrap_plane_key(b"k" * 32, "did:web:x", plane_id="ws")
        with self.assertRaises(CryptoError):
            wrap_plane_key(b"k" * 32, ALICE_DID, plane_id="")
        with self.assertRaises(CryptoError):
            wrap_plane_key(b"k" * 32, ALICE_DID, plane_id="ws", key_gen=True)
        row = wrap_plane_key(b"k" * 32, ALICE_DID, plane_id="ws")
        bad_secret = ALICE_SEED + b"x" * 32
        with self.assertRaises(CryptoError):
            unwrap_plane_key(row, bad_secret)


class OpPayloadEncryptionTests(unittest.TestCase):
    def test_round_trip(self):
        key = generate_plane_key()
        payload = {"text": "hello", "nested": {"n": 1, "ok": True}}
        row = encrypt_op_payload(key, payload, plane_id="ws-alpha", op_ord=7, signer_did=ALICE_DID, key_gen=2)
        self.assertEqual(row["schema"], OP_E2E_SCHEMA)
        out = decrypt_op_payload(
            key, row, expected_plane_id="ws-alpha", expected_ord=7, expected_signer_did=ALICE_DID)
        self.assertEqual(out, payload)

    def test_one_bit_ciphertext_tamper_refused(self):
        key = b"p" * 32
        row = sealed_op(key)
        bad = dict(row, ct=flip_b64_byte(row["ct"]))
        with self.assertRaises(CryptoError):
            decrypt_op_payload(key, bad, expected_plane_id="ws-alpha", expected_ord=7, expected_signer_did=ALICE_DID)

    def test_aad_plane_ord_signer_and_key_gen_binding(self):
        key = b"p" * 32
        row = sealed_op(key, key_gen=2)
        cases = [
            ("wrong plane", key, row, "ws-beta", 7, ALICE_DID),
            ("wrong ord", key, row, "ws-alpha", 8, ALICE_DID),
            ("wrong signer", key, row, "ws-alpha", 7, BOB_DID),
            ("wrong key", b"q" * 32, row, "ws-alpha", 7, ALICE_DID),
            ("key generation swapped", key, dict(row, key_gen=3), "ws-alpha", 7, ALICE_DID),
        ]
        for name, use_key, sealed, plane, ordinal, signer in cases:
            with self.subTest(name=name):
                with self.assertRaises(CryptoError):
                    decrypt_op_payload(
                        use_key, sealed, expected_plane_id=plane,
                        expected_ord=ordinal, expected_signer_did=signer)

    def test_schema_shape_and_encoding_refusals(self):
        key = b"p" * 32
        row = sealed_op(key)
        cases = [
            ("bad schema", dict(row, schema="other")),
            ("bad plane", dict(row, plane_id="")),
            ("bad key gen", dict(row, key_gen=0)),
            ("short nonce", dict(row, nonce="AAAA")),
            ("short ct", dict(row, ct="AAAA")),
            ("unknown", dict(row, op_ord=7)),
        ]
        for name, bad in cases:
            with self.subTest(name=name):
                with self.assertRaises(CryptoError):
                    decrypt_op_payload(key, bad, expected_plane_id="ws-alpha", expected_ord=7, expected_signer_did=ALICE_DID)
        for key_name in set(row):
            bad = dict(row)
            del bad[key_name]
            with self.subTest(name=f"missing {key_name}"):
                with self.assertRaises(CryptoError):
                    decrypt_op_payload(key, bad, expected_plane_id="ws-alpha", expected_ord=7, expected_signer_did=ALICE_DID)

    def test_encrypt_input_validation(self):
        with self.assertRaises(CryptoError):
            encrypt_op_payload(b"short", {}, plane_id="ws", op_ord=1, signer_did=ALICE_DID)
        with self.assertRaises(CryptoError):
            encrypt_op_payload(b"p" * 32, [], plane_id="ws", op_ord=1, signer_did=ALICE_DID)
        with self.assertRaises(CryptoError):
            encrypt_op_payload(b"p" * 32, {}, plane_id="ws", op_ord=-1, signer_did=ALICE_DID)
        with self.assertRaises(CryptoError):
            encrypt_op_payload(b"p" * 32, {}, plane_id="ws", op_ord=1, signer_did="did:web:x")

    def test_wire_error_subclass(self):
        self.assertTrue(issubclass(CryptoError, WireError))


if __name__ == "__main__":
    unittest.main()
