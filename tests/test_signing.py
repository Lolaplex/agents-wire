"""Signed-envelope profile (oplog-sig-ed25519/1) contract tests."""
import hashlib
import json
import unittest
from pathlib import Path

from agents_oplog_spec import (
    canonical_envelope_bytes,
    validate_batch,
    validate_envelope,
    validate_v1_envelope,
    validate_v2_envelope,
)
from agents_oplog_spec.errors import EnvelopeError
from agents_oplog_spec.signing import (
    SIG_DOMAIN,
    SIG_PROFILE,
    SIG_VERSION,
    attach_auth,
    signing_preimage,
    validate_auth,
    validate_scope,
)

ROOT = Path(__file__).resolve().parents[1]

SIGNER = "did:key:z" + "6MkH" + "a" * 32
SIG = "A" * 86


def valid_v1():
    return {
        "v": 1,
        "actor": "nodeA",
        "seq": 1,
        "hlc": "0000000017000.00000.nodeA",
        "op": "assert",
        "note": None,
        "datoms": [{"e": "e", "a": "test:title", "v": "x", "added": True}],
    }


def valid_v2():
    return {
        "v": 2,
        "actor": "nodeA",
        "seq": 2,
        "hlc": "0000000017000.00001.nodeA",
        "op": "events",
        "note": None,
        "events": [{
            "session": "s1",
            "type": "message",
            "ts": "2026-11-22T10:00:00Z",
            "sync_scope": "workspace",
            "origin_class": "first_party",
            "event_id": "ev-1",
        }],
    }


def valid_auth():
    return {"v": SIG_VERSION, "signer": SIGNER, "sig": SIG}


class GoldenSigningVectorTests(unittest.TestCase):
    def test_golden_signing_vectors_exact_bytes_and_hashes(self):
        data = json.loads((ROOT / "vectors" / "canonical_golden.json").read_text(encoding="utf-8"))
        preimages = [v for v in data["vectors"] if v["kind"] == "signing_preimage"]
        self.assertEqual(len(preimages), 4)
        for vector in preimages:
            with self.subTest(vector=vector["name"]):
                actual = signing_preimage(vector["input"], vector["scope"])
                self.assertEqual(actual, vector["preimage_text"].encode("utf-8"))
                self.assertEqual(hashlib.sha256(actual).hexdigest(), vector["sha256"])
                self.assertEqual(len(actual), vector["byte_length"])

    def test_golden_attr_hmac_vectors_exact_notes(self):
        data = json.loads((ROOT / "vectors" / "canonical_golden.json").read_text(encoding="utf-8"))
        rows = [v for v in data["vectors"] if v["kind"] == "attr_hmac"]
        self.assertEqual(len(rows), 2)
        from agents_oplog_spec.ops import encode_attr_hmac_scrub, keyed_value_fingerprint, parse_scrub_note

        for vector in rows:
            with self.subTest(vector=vector["name"]):
                key = bytes.fromhex(vector["key_hex"])
                self.assertEqual(
                    keyed_value_fingerprint(vector["attr"], vector["value"], key),
                    vector["fingerprint"])
                self.assertEqual(
                    encode_attr_hmac_scrub(vector["attr"], vector["value"], key, gen=vector["gen"]),
                    vector["note"])
                parsed = parse_scrub_note(vector["note"])
                self.assertEqual(parsed.kind, "attr_hmac")
                self.assertEqual(parsed.target, vector["attr"])
                self.assertEqual(parsed.value, vector["fingerprint"])
                self.assertEqual(parsed.key_gen, vector["gen"])


class ValidateScopeTests(unittest.TestCase):
    def test_valid_scopes(self):
        self.assertEqual(validate_scope("ws:alpha"), "ws:alpha")
        self.assertEqual(validate_scope("user:u_1"), "user:u_1")
        self.assertEqual(validate_scope("ws:a-b.c_d"), "ws:a-b.c_d")

    def test_invalid_scopes_are_loud(self):
        for bad in ("", "ws:", "core:x", "ws:has space", "ws:has/slash",
                    "ws:has\nnewline", "user:", None, 42, "ws:" + "x" * 129):
            with self.subTest(bad=bad):
                with self.assertRaises(EnvelopeError):
                    validate_scope(bad)


class ValidateAuthTests(unittest.TestCase):
    def test_valid_auth_round_trip(self):
        row = validate_auth(valid_auth())
        self.assertEqual(row, {"v": 1, "signer": SIGNER, "sig": SIG})

    def test_profile_constants(self):
        self.assertEqual(SIG_PROFILE, "oplog-sig-ed25519/1")
        self.assertEqual(SIG_DOMAIN, "agents-oplog-sig/1")
        self.assertEqual(SIG_VERSION, 1)

    def test_missing_and_unknown_keys_refused(self):
        for key in ("v", "signer", "sig"):
            bad = valid_auth()
            del bad[key]
            with self.subTest(missing=key):
                with self.assertRaisesRegex(EnvelopeError, "missing"):
                    validate_auth(bad)
        bad = dict(valid_auth(), extra="x")
        with self.assertRaisesRegex(EnvelopeError, "unknown"):
            validate_auth(bad)

    def test_bad_versions_refused(self):
        for bad_v in (0, 2, "1", True, None, 1.0):
            with self.subTest(v=bad_v):
                with self.assertRaises(EnvelopeError):
                    validate_auth(dict(valid_auth(), v=bad_v))

    def test_bad_signers_refused(self):
        for bad in ("", "did:web:example.com", "did:key:z", "did:key:z" + "0" * 32,
                    "did:key:z" + "OIl" + "a" * 29, "did:key:z" + "a" * 31,
                    "did:key:z" + "a" * 129, None, 42):
            with self.subTest(signer=bad):
                with self.assertRaises(EnvelopeError):
                    validate_auth(dict(valid_auth(), signer=bad))

    def test_bad_sigs_refused(self):
        for bad in ("", "A" * 85, "A" * 87, "A" * 84 + "==", "A" * 85 + "+",
                    "A" * 85 + "/", None, 42):
            with self.subTest(sig=bad):
                with self.assertRaises(EnvelopeError):
                    validate_auth(dict(valid_auth(), sig=bad))

    def test_non_object_auth_refused(self):
        for bad in (None, "sig", [], 42):
            with self.subTest(auth=bad):
                with self.assertRaises(EnvelopeError):
                    validate_auth(bad)


class SigningPreimageTests(unittest.TestCase):
    def test_deterministic_and_domain_separated(self):
        env = valid_v1()
        one = signing_preimage(env, "ws:alpha")
        two = signing_preimage(env, "ws:alpha")
        self.assertEqual(one, two)
        self.assertTrue(one.startswith(f"{SIG_DOMAIN}\nws:alpha\n".encode("utf-8")))

    def test_scope_binding_changes_bytes(self):
        env = valid_v1()
        scopes = ("ws:alpha", "ws:beta", "user:u_1")
        preimages = {s: signing_preimage(env, s) for s in scopes}
        self.assertEqual(len(set(preimages.values())), 3)

    def test_auth_never_enters_preimage_or_canonical_bytes(self):
        env = valid_v1()
        signed = attach_auth(env, signer=SIGNER, sig=SIG)
        self.assertIn("auth", signed)
        self.assertEqual(signing_preimage(signed, "ws:alpha"), signing_preimage(env, "ws:alpha"))
        self.assertEqual(canonical_envelope_bytes(signed), canonical_envelope_bytes(env))
        self.assertNotIn(b"auth", canonical_envelope_bytes(signed))

    def test_preimage_rejects_malformed_envelope_and_scope(self):
        with self.assertRaises(EnvelopeError):
            signing_preimage(valid_v1(), "bad scope")
        bad = valid_v1()
        bad["datoms"] = []
        with self.assertRaises(EnvelopeError):
            signing_preimage(bad, "ws:alpha")

    def test_preimage_v2_events(self):
        pre = signing_preimage(valid_v2(), "user:u_1")
        self.assertTrue(pre.startswith(f"{SIG_DOMAIN}\nuser:u_1\n".encode("utf-8")))


class SignedEnvelopeValidationTests(unittest.TestCase):
    def test_signed_v1_validates_and_preserves_auth(self):
        env = dict(valid_v1(), auth=valid_auth())
        row = validate_v1_envelope(env)
        self.assertEqual(row["auth"], valid_auth())

    def test_unsigned_v1_omits_auth(self):
        row = validate_v1_envelope(valid_v1())
        self.assertNotIn("auth", row)

    def test_signed_v2_validates_and_preserves_auth(self):
        env = dict(valid_v2(), auth=valid_auth())
        row = validate_v2_envelope(env)
        self.assertEqual(row["auth"], valid_auth())
        self.assertNotIn("auth", validate_v2_envelope(valid_v2()))

    def test_null_auth_rejected(self):
        with self.assertRaises(EnvelopeError):
            validate_v1_envelope(dict(valid_v1(), auth=None))
        with self.assertRaises(EnvelopeError):
            validate_v2_envelope(dict(valid_v2(), auth=None))

    def test_malformed_auth_rejected_at_envelope_boundary(self):
        for bad_auth in ({"v": 1, "signer": SIGNER, "sig": SIG, "x": 1},
                         {"v": 2, "signer": SIGNER, "sig": SIG},
                         {"v": 1, "signer": "did:web:x", "sig": SIG},
                         {"v": 1, "signer": SIGNER, "sig": "short"}):
            with self.subTest(auth=bad_auth):
                with self.assertRaises(EnvelopeError):
                    validate_v1_envelope(dict(valid_v1(), auth=bad_auth))

    def test_validate_envelope_dispatches_signed_versions(self):
        self.assertEqual(validate_envelope(dict(valid_v1(), auth=valid_auth()))["v"], 1)
        self.assertEqual(validate_envelope(dict(valid_v2(), auth=valid_auth()))["v"], 2)

    def test_batch_accepts_signed_and_unsigned_envelopes(self):
        batch = {
            "v": 1,
            "ws": "alpha",
            "batch_cursor": 7,
            "envelopes": [valid_v1(), dict(valid_v1(), auth=valid_auth(), seq=2)],
        }
        rows = validate_batch(batch)["envelopes"]
        self.assertNotIn("auth", rows[0])
        self.assertEqual(rows[1]["auth"], valid_auth())

    def test_attach_auth_validates_inputs(self):
        with self.assertRaises(EnvelopeError):
            attach_auth(valid_v1(), signer="did:web:wrong", sig=SIG)
        with self.assertRaises(EnvelopeError):
            attach_auth(valid_v1(), signer=SIGNER, sig="short")
        bad = valid_v1()
        bad["op"] = "not-an-op"
        with self.assertRaises(EnvelopeError):
            attach_auth(bad, signer=SIGNER, sig=SIG)


if __name__ == "__main__":
    unittest.main()
