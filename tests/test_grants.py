"""Signed workspace grant and remote dispatch contract tests."""
import hashlib
import unittest

from agents_wire._keys import did_from_secret
from agents_wire.canon import canonical_json_bytes
from agents_wire.errors import DispatchError, GrantError, WireError
from agents_wire.grants import (
    DISPATCH_SCHEMA,
    GRANT_SCHEMA,
    payload_digest,
    sign_dispatch,
    sign_ws_grant,
    verify_dispatch,
    verify_ws_grant,
)

ISSUER_SEED = bytes(range(32))
CALLER_SEED = bytes(range(32, 64))
OTHER_SEED = bytes(range(64, 96))
ISSUER_DID = did_from_secret(ISSUER_SEED)
OTHER_DID = did_from_secret(OTHER_SEED)


def grant(**overrides):
    kwargs = {
        "ws_id": "ws-alpha",
        "issuer_device_id": "issuer-device",
        "subject_did": OTHER_DID,
        "role": "member",
        "ttl_seconds": 300,
        "issued_at": 1_000,
        "jti": "grant-1",
    }
    kwargs.update(overrides)
    return sign_ws_grant(ISSUER_SEED, **kwargs)


def dispatch(**overrides):
    kwargs = {
        "action": "turn",
        "ws_id": "ws-alpha",
        "session_id": "session-1",
        "caller_device_id": "caller-device",
        "target_device_id": "target-device",
        "payload": {"prompt": "hello", "n": 1},
        "ttl_seconds": 120,
        "issued_at": 1_000,
        "nonce": "nonce-1",
    }
    kwargs.update(overrides)
    return sign_dispatch(CALLER_SEED, **kwargs)


def tamper_sig(row):
    out = dict(row)
    out["sig"] = ("B" if row["sig"][0] == "A" else "A") + row["sig"][1:]
    return out


class WorkspaceGrantTests(unittest.TestCase):
    def test_round_trip_specific_subject_and_min_ord(self):
        row = grant(min_ord=7)
        verified = verify_ws_grant(
            row,
            now=1_100,
            expected_ws_id="ws-alpha",
            expected_subject_did=OTHER_DID,
            trusted_issuers={ISSUER_DID},
            revoked_jtis=set(),
            allowed_roles={"member", "host"},
        )
        self.assertEqual(verified["schema"], GRANT_SCHEMA)
        self.assertEqual(verified["issuer_did"], ISSUER_DID)
        self.assertEqual(verified["min_ord"], 7)
        self.assertEqual(verified["exp"], 1_300)

    def test_round_trip_open_invite_wildcard(self):
        row = grant(subject_did="*", jti="grant-open")
        verified = verify_ws_grant(row, now=1_100, expected_subject_did=OTHER_DID)
        self.assertEqual(verified["subject_did"], "*")

    def test_jti_auto_minted_unique_nonempty(self):
        one = grant(jti=None)
        two = grant(jti=None)
        self.assertTrue(one["jti"])
        self.assertTrue(two["jti"])
        self.assertNotEqual(one["jti"], two["jti"])

    def test_shape_schema_type_and_time_refusals(self):
        good = grant()
        cases = []
        for key in ("schema", "ws_id", "issuer_did", "issuer_device_id", "subject_did", "role", "issued_at", "exp", "jti", "sig"):
            bad = dict(good)
            del bad[key]
            cases.append((f"missing {key}", bad))
        cases.extend([
            ("bad schema", dict(good, schema="other")),
            ("bad ws type", dict(good, ws_id=1)),
            ("empty device", dict(good, issuer_device_id="")),
            ("bad issuer did", dict(good, issuer_did="did:web:example")),
            ("bad subject did", dict(good, subject_did="did:key:zbad")),
            ("bad role", dict(good, role="owner")),
            ("bool issued_at", dict(good, issued_at=True)),
            ("exp not after issued", dict(good, exp=1_000)),
            ("empty jti", dict(good, jti="")),
            ("negative min_ord", dict(good, min_ord=-1)),
            ("unknown key", dict(good, extra=True)),
        ])
        for name, bad in cases:
            with self.subTest(name=name):
                with self.assertRaises(GrantError):
                    verify_ws_grant(bad, now=1_100)

    def test_signing_bad_inputs_fail_closed(self):
        for kwargs in (
            {"subject_did": "not-a-did"},
            {"role": "owner"},
            {"ttl_seconds": 0},
            {"issued_at": True},
            {"min_ord": -1},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(GrantError):
                    grant(**kwargs)
        with self.assertRaises(GrantError):
            sign_ws_grant(b"short", ws_id="ws", issuer_device_id="d", subject_did="*")

    def test_expiry_and_not_yet_valid_are_fail_closed(self):
        row = grant()
        with self.assertRaisesRegex(GrantError, "expired"):
            verify_ws_grant(row, now=row["exp"] + 61, clock_skew=60)
        with self.assertRaisesRegex(GrantError, "not yet valid"):
            verify_ws_grant(row, now=row["issued_at"] - 61, clock_skew=60)
        verify_ws_grant(row, now=row["exp"] + 60, clock_skew=60)
        verify_ws_grant(row, now=row["issued_at"] - 60, clock_skew=60)

    def test_nonfinite_time_inputs_refused(self):
        row = grant()
        for bad_now in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(now=bad_now):
                with self.assertRaises(GrantError):
                    verify_ws_grant(row, now=bad_now)
        for bad_skew in (float("nan"), float("inf"), -1):
            with self.subTest(skew=bad_skew):
                with self.assertRaises(GrantError):
                    verify_ws_grant(row, now=1_100, clock_skew=bad_skew)

    def test_binding_trust_revocation_and_role_refusals(self):
        row = grant()
        cases = [
            ("ws", {"expected_ws_id": "ws-beta"}),
            ("subject", {"expected_subject_did": ISSUER_DID}),
            ("issuer trust", {"trusted_issuers": {OTHER_DID}}),
            ("revoked", {"revoked_jtis": {row["jti"]}}),
            ("role", {"allowed_roles": {"host"}}),
        ]
        for name, kwargs in cases:
            with self.subTest(name=name):
                with self.assertRaises(GrantError):
                    verify_ws_grant(row, now=1_100, **kwargs)

    def test_tampered_payload_or_signature_refused(self):
        row = grant()
        with self.assertRaises(GrantError):
            verify_ws_grant(tamper_sig(row), now=1_100)
        with self.assertRaises(GrantError):
            verify_ws_grant(dict(row, role="host"), now=1_100)
        with self.assertRaises(GrantError):
            verify_ws_grant(dict(row, ws_id="ws-beta"), now=1_100)

    def test_wire_error_subclass(self):
        self.assertTrue(issubclass(GrantError, WireError))


class DispatchTests(unittest.TestCase):
    def test_payload_digest_uses_canonical_json(self):
        payload = {"b": [True, None], "a": "x"}
        self.assertEqual(payload_digest(payload), hashlib.sha256(canonical_json_bytes(payload)).hexdigest())
        self.assertEqual(payload_digest({"a": 1, "b": 2}), payload_digest({"b": 2, "a": 1}))

    def test_round_trip(self):
        payload = {"prompt": "hello", "n": 1}
        row = dispatch()
        seen = set()
        verified = verify_dispatch(
            row,
            payload,
            now=1_100,
            expected_target_device_id="target-device",
            expected_ws_id="ws-alpha",
            expected_action="turn",
            trusted_callers={did_from_secret(CALLER_SEED)},
            seen_nonces=seen,
        )
        self.assertEqual(verified["schema"], DISPATCH_SCHEMA)
        self.assertIn(row["nonce"], seen)

    def test_nonce_auto_minted_unique_nonempty(self):
        one = dispatch(nonce=None)
        two = dispatch(nonce=None)
        self.assertTrue(one["nonce"])
        self.assertNotEqual(one["nonce"], two["nonce"])

    def test_shape_schema_action_digest_time_refusals(self):
        payload = {"prompt": "hello", "n": 1}
        good = dispatch()
        cases = [
            ("bad schema", dict(good, schema="other")),
            ("bad action", dict(good, action="exec")),
            ("empty ws", dict(good, ws_id="")),
            ("empty session", dict(good, session_id="")),
            ("bad caller", dict(good, caller_did="did:web:x")),
            ("bad target", dict(good, target_device_id="")),
            ("upper digest", dict(good, payload_sha256="A" * 64)),
            ("short digest", dict(good, payload_sha256="a" * 63)),
            ("bool issued", dict(good, issued_at=True)),
            ("bad exp", dict(good, exp=1_000)),
            ("empty nonce", dict(good, nonce="")),
            ("unknown", dict(good, extra=1)),
        ]
        for name, bad in cases:
            with self.subTest(name=name):
                with self.assertRaises(DispatchError):
                    verify_dispatch(bad, payload, now=1_100)
        for key in set(good):
            bad = dict(good)
            del bad[key]
            with self.subTest(name=f"missing {key}"):
                with self.assertRaises(DispatchError):
                    verify_dispatch(bad, payload, now=1_100)

    def test_expiry_not_yet_valid_and_binding_refusals(self):
        payload = {"prompt": "hello", "n": 1}
        row = dispatch()
        with self.assertRaisesRegex(DispatchError, "expired"):
            verify_dispatch(row, payload, now=row["exp"] + 61)
        with self.assertRaisesRegex(DispatchError, "not yet valid"):
            verify_dispatch(row, payload, now=row["issued_at"] - 61)
        with self.assertRaises(DispatchError):
            verify_dispatch(row, payload, now=float("nan"))
        with self.assertRaises(DispatchError):
            verify_dispatch(row, payload, now=1_100, clock_skew=float("inf"))
        cases = [
            ("target", {"expected_target_device_id": "other"}),
            ("ws", {"expected_ws_id": "other"}),
            ("action", {"expected_action": "query"}),
            ("trust", {"trusted_callers": {OTHER_DID}}),
        ]
        for name, kwargs in cases:
            with self.subTest(name=name):
                with self.assertRaises(DispatchError):
                    verify_dispatch(row, payload, now=1_100, **kwargs)

    def test_replay_nonce_refused_and_success_marks_seen(self):
        payload = {"prompt": "hello", "n": 1}
        row = dispatch()
        seen = set()
        verify_dispatch(row, payload, now=1_100, seen_nonces=seen)
        with self.assertRaisesRegex(DispatchError, "replay"):
            verify_dispatch(row, payload, now=1_100, seen_nonces=seen)
        with self.assertRaisesRegex(DispatchError, "replay"):
            verify_dispatch(row, payload, now=1_100, seen_nonces={row["nonce"]})

    def test_payload_digest_mismatch_refused(self):
        row = dispatch()
        with self.assertRaisesRegex(DispatchError, "digest mismatch"):
            verify_dispatch(row, {"prompt": "forged"}, now=1_100)

    def test_tampered_signature_or_signed_field_refused(self):
        payload = {"prompt": "hello", "n": 1}
        row = dispatch()
        for bad in (tamper_sig(row), dict(row, target_device_id="other"), dict(row, action="query")):
            with self.subTest(bad=bad):
                with self.assertRaises(DispatchError):
                    verify_dispatch(bad, payload, now=1_100)

    def test_wire_error_subclass(self):
        self.assertTrue(issubclass(DispatchError, WireError))


if __name__ == "__main__":
    unittest.main()
