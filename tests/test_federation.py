"""Cross-klanker federation wire contract tests."""
import copy
import time
import unittest

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from agents_wire import (
    A2A_E2E_DOMAIN,
    A2A_E2E_SCHEMA,
    AGENT_CARD_SCHEMA,
    FEDERATION_GRANT_SCHEMA,
    FederationCryptoError,
    FederationError,
    FederationExpiryError,
    FederationRecipientError,
    FederationSchemaError,
    FederationScopeError,
    FederationSignatureError,
    VerifiedAgentCard,
    VerifiedGrant,
    build_agent_card,
    open_a2a_envelope,
    seal_a2a_envelope,
    sign_agent_card,
    sign_federation_grant,
    verify_agent_card,
    verify_federation_grant,
)
from agents_wire._keys import b64url_decode, b64url_encode, did_from_secret, sign_ed25519
from agents_wire.canon import canonical_json_bytes

ALICE_SEED = bytes(range(32))
BOB_SEED = bytes(range(32, 64))
CAROL_SEED = bytes(range(64, 96))
ALICE_DID = did_from_secret(ALICE_SEED)
BOB_DID = did_from_secret(BOB_SEED)
CAROL_DID = did_from_secret(CAROL_SEED)
ALICE_XSK = b"a" * 32
BOB_XSK = b"b" * 32
CAROL_XSK = b"c" * 32


def x_public(x_private):
    return X25519PrivateKey.from_private_bytes(x_private).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


ALICE_XPUB = x_public(ALICE_XSK)
BOB_XPUB = x_public(BOB_XSK)
CAROL_XPUB = x_public(CAROL_XSK)


def flip_b64_byte(value, byte_index=0):
    raw = bytearray(b64url_decode(value, FederationError, "test"))
    raw[byte_index] ^= 1
    return b64url_encode(bytes(raw))


def signed_card(seed=ALICE_SEED, **overrides):
    kwargs = {
        "did": did_from_secret(seed),
        "x25519_pub": ALICE_XPUB,
        "inbox_url": "https://klanker-a.example/inbox",
        "public_personas": [
            {"slug": "ops", "summary": "Operations persona"},
            "public-research",
        ],
        "issued_at": 1_000,
        "expires_at": 2_000,
    }
    kwargs.update(overrides)
    return sign_agent_card(build_agent_card(**kwargs), seed)


def signed_grant(seed=ALICE_SEED, **overrides):
    kwargs = {
        "subject_did": BOB_DID,
        "scopes": ["a2a.send", "a2a.read"],
        "grant_id": "grant-1",
        "max_rpm": 60,
        "issued_at": 1_000,
        "expires_at": 2_000,
    }
    kwargs.update(overrides)
    return sign_federation_grant(seed, **kwargs)


def payload(**overrides):
    out = {
        "msg_id": "msg-1",
        "thread_id": "thread-1",
        "from_persona": "ops",
        "to_persona": "research",
        "body": "hello federation",
        "sent_at": 1_000,
        "grant_id": "grant-1",
        "meta": {"priority": "normal", "n": 1},
    }
    out.update(overrides)
    return out


def envelope(**overrides):
    kwargs = {
        "payload": payload(),
        "sender_did": ALICE_DID,
        "sender_ed25519_sk": ALICE_SEED,
        "recipient_did": BOB_DID,
        "recipient_x25519_pub": BOB_XPUB,
    }
    kwargs.update(overrides)
    return seal_a2a_envelope(**kwargs)


def resign_envelope(row, seed=ALICE_SEED):
    unsigned = {key: value for key, value in row.items() if key != "sig"}
    preimage = f"{A2A_E2E_DOMAIN}\n".encode("utf-8") + canonical_json_bytes(unsigned)
    row["sig"] = sign_ed25519(seed, preimage)
    return row


class FederationConstantTests(unittest.TestCase):
    def test_schema_constants_and_error_hierarchy(self):
        self.assertEqual(AGENT_CARD_SCHEMA, "a2a-card/1")
        self.assertEqual(FEDERATION_GRANT_SCHEMA, "fed-grant-ed25519/1")
        self.assertEqual(A2A_E2E_SCHEMA, "e2e-a2a/1")
        for error_type in (
            FederationSchemaError,
            FederationSignatureError,
            FederationExpiryError,
            FederationScopeError,
            FederationRecipientError,
            FederationCryptoError,
        ):
            self.assertTrue(issubclass(error_type, FederationError))


class AgentCardTests(unittest.TestCase):
    def test_valid_round_trip_and_verified_mapping_access(self):
        card = signed_card()
        verified = verify_agent_card(card, now=1_500)
        self.assertIsInstance(verified, VerifiedAgentCard)
        self.assertEqual(verified.kind, AGENT_CARD_SCHEMA)
        self.assertEqual(verified["did"], ALICE_DID)
        self.assertEqual(verified.as_dict(), card)
        self.assertEqual(len(verified["x25519_pub"]), 43)

    def test_build_accepts_base64_x25519_public_key(self):
        encoded = b64url_encode(ALICE_XPUB)
        card = build_agent_card(
            ALICE_DID,
            encoded,
            "http://localhost:8080/inbox",
            [],
            issued_at=1_000,
            expires_at=2_000,
        )
        self.assertEqual(card["x25519_pub"], encoded)
        signed = sign_agent_card(card, ALICE_SEED)
        verify_agent_card(signed, now=1_500)

    def test_tampered_unsigned_field_breaks_signature(self):
        card = signed_card()
        for key, value in (
            ("inbox_url", "https://evil.example/inbox"),
            ("x25519_pub", b64url_encode(BOB_XPUB)),
            ("public_personas", ["forged"]),
            ("issued_at", 1_001),
            ("expires_at", 2_001),
        ):
            with self.subTest(key=key):
                bad = copy.deepcopy(card)
                bad[key] = value
                with self.assertRaises(FederationSignatureError):
                    verify_agent_card(bad, now=1_500)

    def test_expired_and_not_yet_valid_cards_refused(self):
        expired = signed_card(issued_at=100, expires_at=200)
        with self.assertRaisesRegex(FederationExpiryError, "expired"):
            verify_agent_card(expired, now=200)
        future = signed_card(issued_at=1_500, expires_at=2_500)
        with self.assertRaisesRegex(FederationExpiryError, "not yet valid"):
            verify_agent_card(future, now=1_499)
        verify_agent_card(future, now=1_500)
        verify_agent_card(expired, now=199)

    def test_card_schema_shape_and_scalar_refusals(self):
        good = signed_card()
        for key in set(good):
            bad = dict(good)
            del bad[key]
            with self.subTest(missing=key):
                with self.assertRaises(FederationError):
                    verify_agent_card(bad, now=1_500)
        cases = [
            ("unknown", dict(good, extra=True)),
            ("bad kind", dict(good, kind="a2a-card/2")),
            ("bad did", dict(good, did="did:web:example")),
            ("short x key", dict(good, x25519_pub=b64url_encode(b"short"))),
            ("bad url scheme", dict(good, inbox_url="ftp://example/inbox")),
            ("relative url", dict(good, inbox_url="/inbox")),
            ("whitespace url", dict(good, inbox_url="https://example/in box")),
            ("bad personas", dict(good, public_personas=[1])),
            ("empty persona", dict(good, public_personas=[""])),
            ("bool time", dict(good, issued_at=True)),
            ("bad time order", dict(good, expires_at=1_000)),
        ]
        for name, bad in cases:
            with self.subTest(case=name):
                with self.assertRaises(FederationError):
                    verify_agent_card(bad, now=1_500)

    def test_signing_secret_must_match_card_did(self):
        unsigned = build_agent_card(
            ALICE_DID,
            ALICE_XPUB,
            "https://klanker-a.example/inbox",
            [],
            issued_at=1_000,
            expires_at=2_000,
        )
        with self.assertRaises(FederationSignatureError):
            sign_agent_card(unsigned, BOB_SEED)


class FederationGrantTests(unittest.TestCase):
    def test_valid_round_trip_and_verified_mapping_access(self):
        grant = signed_grant()
        verified = verify_federation_grant(
            grant,
            expected_issuer=ALICE_DID,
            expected_subject=BOB_DID,
            required_scope="a2a.send",
            now=1_500,
        )
        self.assertIsInstance(verified, VerifiedGrant)
        self.assertEqual(verified.kind, FEDERATION_GRANT_SCHEMA)
        self.assertEqual(verified["issuer_did"], ALICE_DID)
        self.assertEqual(verified.max_rpm, 60)
        self.assertEqual(verified.as_dict(), grant)

    def test_optional_max_rpm_and_generated_grant_id(self):
        grant = sign_federation_grant(
            ALICE_SEED,
            subject_did=BOB_DID,
            scopes=["a2a.send"],
            issued_at=1_000,
            expires_at=2_000,
        )
        self.assertNotIn("max_rpm", grant)
        self.assertTrue(grant["grant_id"])
        verify_federation_grant(grant, now=1_500)

    def test_wrong_scope_issuer_and_subject_refused(self):
        grant = signed_grant()
        with self.assertRaisesRegex(FederationScopeError, "a2a.admin"):
            verify_federation_grant(grant, required_scope="a2a.admin", now=1_500)
        with self.assertRaisesRegex(FederationSignatureError, "issuer"):
            verify_federation_grant(grant, expected_issuer=CAROL_DID, now=1_500)
        with self.assertRaisesRegex(FederationSignatureError, "subject"):
            verify_federation_grant(grant, expected_subject=CAROL_DID, now=1_500)

    def test_expired_and_not_yet_valid_grants_refused(self):
        expired = signed_grant(issued_at=100, expires_at=200)
        with self.assertRaisesRegex(FederationExpiryError, "expired"):
            verify_federation_grant(expired, now=200)
        future = signed_grant(issued_at=1_500, expires_at=2_500)
        with self.assertRaisesRegex(FederationExpiryError, "not yet valid"):
            verify_federation_grant(future, now=1_499)
        verify_federation_grant(future, now=1_500)

    def test_tampered_grant_field_breaks_signature(self):
        grant = signed_grant()
        for key, value in (
            ("subject_did", CAROL_DID),
            ("scopes", ["a2a.send", "a2a.admin"]),
            ("max_rpm", 600),
            ("issued_at", 1_001),
            ("expires_at", 2_001),
        ):
            with self.subTest(key=key):
                bad = copy.deepcopy(grant)
                bad[key] = value
                with self.assertRaises(FederationSignatureError):
                    verify_federation_grant(bad, now=1_500)

    def test_grant_schema_shape_and_scalar_refusals(self):
        good = signed_grant()
        for key in set(good):
            bad = dict(good)
            del bad[key]
            with self.subTest(missing=key):
                with self.assertRaises(FederationError):
                    verify_federation_grant(bad, now=1_500)
        cases = [
            ("unknown", dict(good, extra=True)),
            ("bad kind", dict(good, kind="fed-grant-ed25519/2")),
            ("empty grant id", dict(good, grant_id="")),
            ("bad issuer", dict(good, issuer_did="did:web:example")),
            ("bad subject", dict(good, subject_did="did:web:example")),
            ("scopes not list", dict(good, scopes="a2a.send")),
            ("empty scope", dict(good, scopes=["a2a.send", ""])),
            ("zero rpm", dict(good, max_rpm=0)),
            ("bool rpm", dict(good, max_rpm=True)),
            ("bad time order", dict(good, expires_at=1_000)),
        ]
        for name, bad in cases:
            with self.subTest(case=name):
                with self.assertRaises(FederationError):
                    verify_federation_grant(bad, now=1_500)

    def test_signing_secret_must_match_issuer(self):
        with self.assertRaises(FederationSignatureError):
            sign_federation_grant(
                BOB_SEED,
                issuer_did=ALICE_DID,
                subject_did=BOB_DID,
                scopes=["a2a.send"],
                issued_at=1_000,
                expires_at=2_000,
            )


class A2AEnvelopeTests(unittest.TestCase):
    def test_valid_round_trip_and_ciphertext_is_opaque(self):
        row = envelope()
        opened = open_a2a_envelope(
            row,
            recipient_did=BOB_DID,
            recipient_x25519_sk=BOB_XSK,
            expected_sender_did=ALICE_DID,
        )
        self.assertEqual(opened, payload())
        self.assertEqual(row["kind"], A2A_E2E_SCHEMA)
        self.assertNotIn("body", row)
        self.assertNotIn("hello federation", row["ciphertext"])
        self.assertNotIn("grant-1", row["ciphertext"])

    def test_sent_at_parameter_and_payload_defaulting(self):
        without_payload_time = payload()
        del without_payload_time["sent_at"]
        row = envelope(payload=without_payload_time, sent_at=1_100)
        self.assertEqual(row["sent_at"], 1_100)
        self.assertEqual(
            open_a2a_envelope(row, recipient_did=BOB_DID, recipient_x25519_sk=BOB_XSK)["sent_at"],
            1_100,
        )
        with self.assertRaises(FederationError):
            envelope(payload=payload(sent_at=1_000), sent_at=1_001)

    def test_tampered_ciphertext_nonce_and_signed_header_fail_closed(self):
        row = envelope()
        cases = [
            ("ciphertext", dict(row, ciphertext=flip_b64_byte(row["ciphertext"]))),
            ("nonce", dict(row, nonce=flip_b64_byte(row["nonce"]))),
            ("msg_id", dict(row, msg_id="msg-forged")),
            ("sender_did", dict(row, sender_did=CAROL_DID)),
            ("recipient_did", dict(row, recipient_did=CAROL_DID)),
            ("sent_at", dict(row, sent_at=1_001)),
        ]
        for name, bad in cases:
            with self.subTest(case=name):
                recipient = bad["recipient_did"]
                key = BOB_XSK if recipient == BOB_DID else CAROL_XSK
                with self.assertRaises(FederationError):
                    open_a2a_envelope(bad, recipient_did=recipient, recipient_x25519_sk=key)

    def test_resigned_tampered_ciphertext_fails_gcm_authentication(self):
        row = envelope()
        bad = dict(row, ciphertext=flip_b64_byte(row["ciphertext"]))
        resign_envelope(bad)
        with self.assertRaisesRegex(FederationCryptoError, "authentication failed"):
            open_a2a_envelope(bad, recipient_did=BOB_DID, recipient_x25519_sk=BOB_XSK)

    def test_wrong_recipient_key_wrong_recipient_and_wrong_sender_refused(self):
        row = envelope()
        with self.assertRaises(FederationCryptoError):
            open_a2a_envelope(row, recipient_did=BOB_DID, recipient_x25519_sk=CAROL_XSK)
        with self.assertRaises(FederationRecipientError):
            open_a2a_envelope(row, recipient_did=CAROL_DID, recipient_x25519_sk=CAROL_XSK)
        with self.assertRaises(FederationSignatureError):
            open_a2a_envelope(
                row,
                recipient_did=BOB_DID,
                recipient_x25519_sk=BOB_XSK,
                expected_sender_did=CAROL_DID,
            )

    def test_max_skew_refuses_stale_or_future_timestamp(self):
        now = int(time.time())
        future = envelope(payload=payload(sent_at=now + 120))
        with self.assertRaises(FederationExpiryError):
            open_a2a_envelope(
                future,
                recipient_did=BOB_DID,
                recipient_x25519_sk=BOB_XSK,
                max_skew_s=30,
            )
        current = envelope(payload=payload(sent_at=now))
        open_a2a_envelope(
            current,
            recipient_did=BOB_DID,
            recipient_x25519_sk=BOB_XSK,
            max_skew_s=30,
        )

    def test_envelope_schema_shape_refusals(self):
        good = envelope()
        for key in set(good):
            bad = dict(good)
            del bad[key]
            with self.subTest(missing=key):
                with self.assertRaises(FederationError):
                    open_a2a_envelope(bad, recipient_did=BOB_DID, recipient_x25519_sk=BOB_XSK)
        cases = [
            ("unknown", dict(good, extra=True)),
            ("bad kind", dict(good, kind="e2e-a2a/2")),
            ("empty msg", dict(good, msg_id="")),
            ("bad sender", dict(good, sender_did="did:web:example")),
            ("bad recipient", dict(good, recipient_did="did:web:example")),
            ("short ephemeral", dict(good, ephemeral_x25519_pub=b64url_encode(b"short"))),
            ("short nonce", dict(good, nonce=b64url_encode(b"short"))),
            ("short ciphertext", dict(good, ciphertext=b64url_encode(b"short"))),
            ("bool sent", dict(good, sent_at=True)),
        ]
        for name, bad in cases:
            with self.subTest(case=name):
                with self.assertRaises(FederationError):
                    open_a2a_envelope(bad, recipient_did=BOB_DID, recipient_x25519_sk=BOB_XSK)

    def test_payload_shape_refusals(self):
        bad_rows = [
            payload(body=1),
            payload(thread_id=""),
            payload(grant_id=""),
            payload(meta=[]),
            payload(sent_at=True),
            payload(extra="unknown"),
        ]
        missing_msg = payload()
        del missing_msg["msg_id"]
        bad_rows.append(missing_msg)
        for bad_payload in bad_rows:
            with self.subTest(payload=bad_payload):
                with self.assertRaises(FederationError):
                    envelope(payload=bad_payload)

    def test_sender_secret_must_match_sender_did(self):
        with self.assertRaises(FederationSignatureError):
            envelope(sender_ed25519_sk=BOB_SEED)


if __name__ == "__main__":
    unittest.main()
