"""Inter-persona/inter-klanker A2A wire contract tests."""
import copy
import hashlib
import json
import unittest
from pathlib import Path

from agents_wire import (
    A2A_CLAIM_DOMAIN,
    A2A_CLAIM_PROFILE,
    A2A_DEFAULT_MAX_HOPS,
    A2A_KINDS,
    A2A_MAX_HOPS_CEILING,
    A2A_MAX_LEASE_SEC,
    A2A_MAX_PAYLOAD_BYTES,
    A2A_MSG_DOMAIN,
    A2A_MSG_PROFILE,
    A2AExpiryError,
    A2ALoopGuardError,
    A2APayloadLimitError,
    A2ASignatureError,
    A2AWireError,
    claim_winner,
    sign_a2a_claim,
    sign_a2a_message,
    validate_a2a_transition,
    verify_a2a_claim,
    verify_a2a_message,
)
from agents_wire._keys import did_from_secret
from agents_wire.canon import canonical_json_bytes

ROOT = Path(__file__).resolve().parents[1]
SEED_A = bytes(range(32))
SEED_B = bytes(range(32, 64))
SEED_C = bytes(range(64, 96))
DID_A = did_from_secret(SEED_A)
DID_B = did_from_secret(SEED_B)
DID_C = did_from_secret(SEED_C)
WS = "ws-alpha"
NONCE = "0123456789abcdef"


def endpoint(persona, *, host_id=None, ws_id=WS, did=None):
    return {
        "did": did,
        "host_id": host_id if host_id is not None else f"host-{persona.lower()}",
        "ws_id": ws_id,
        "persona": persona,
    }


def message(seed=SEED_A, *, persona="A", target="B", **overrides):
    kwargs = {
        "message_id": f"msg-{persona}-1",
        "conversation_id": "conv-1",
        "root_task_id": "root-1",
        "parent_message_id": None,
        "kind": "request",
        "sender": endpoint(persona),
        "to": endpoint(target),
        "budget": {"max_messages": 4, "max_fanout": 2},
        "idempotency_key": f"idem-{persona}-1",
        "issued_at": 1_000,
        "expires_at": 1_200,
        "nonce": NONCE,
        "payload": {
            "subject": "implement wire contract",
            "text": "hello",
            "parts": [{"type": "text", "text": "hello"}],
            "metadata": {"priority": 1},
        },
    }
    kwargs.update(overrides)
    return sign_a2a_message(seed, **kwargs)


def request_child(parent, *, child_id="msg-b-child", target="C", **overrides):
    kwargs = {
        "seed": SEED_B,
        "persona": "B",
        "target": target,
        "message_id": child_id,
        "parent_message_id": parent["message_id"],
        "lineage": parent["lineage"] + [f"B@{WS}"],
        "hop_count": parent["hop_count"] + 1,
        "idempotency_key": f"idem-{child_id}",
    }
    kwargs.update(overrides)
    return message(**kwargs)


def claim(seed=SEED_A, **overrides):
    kwargs = {
        "claim_id": "claim-1",
        "message_id": "msg-a-1",
        "ws_id": WS,
        "persona": "A",
        "claimer_device_id": "device-a",
        "fence_token": 1,
        "lease_sec": 120,
        "issued_at": 1_000,
        "nonce": NONCE,
    }
    kwargs.update(overrides)
    return sign_a2a_claim(seed, **kwargs)


def unsigned(obj):
    return {key: value for key, value in obj.items() if key != "auth"}


class A2AConstantTests(unittest.TestCase):
    def test_profile_constants_and_exception_hierarchy(self):
        self.assertEqual(A2A_MSG_PROFILE, "a2a-msg-ed25519/1")
        self.assertEqual(A2A_MSG_DOMAIN, "agents-a2a-msg/1")
        self.assertEqual(A2A_CLAIM_PROFILE, "a2a-claim-ed25519/1")
        self.assertEqual(A2A_CLAIM_DOMAIN, "agents-a2a-claim/1")
        self.assertEqual(A2A_MAX_HOPS_CEILING, 8)
        self.assertEqual(A2A_DEFAULT_MAX_HOPS, 4)
        self.assertEqual(A2A_MAX_PAYLOAD_BYTES, 65536)
        self.assertEqual(A2A_MAX_LEASE_SEC, 600)
        self.assertEqual(A2A_KINDS, frozenset({"request", "reply", "ack", "nack", "cancel", "dlq"}))
        self.assertTrue(issubclass(A2AWireError, ValueError))
        for error_type in (A2ASignatureError, A2ALoopGuardError, A2APayloadLimitError, A2AExpiryError):
            self.assertTrue(issubclass(error_type, A2AWireError))


class A2AGoldenVectorTests(unittest.TestCase):
    def test_golden_message_vector_exact_bytes_signature_and_hash(self):
        data = json.loads((ROOT / "vectors" / "a2a_vectors.json").read_text(encoding="utf-8"))
        row = data["message"]
        regenerated = sign_a2a_message(bytes.fromhex(row["seed_hex"]), **row["input"])
        self.assertEqual(regenerated, row["envelope"])
        preimage = f"{A2A_MSG_DOMAIN}\n".encode("utf-8") + canonical_json_bytes(unsigned(row["envelope"]))
        self.assertEqual(hashlib.sha256(preimage).hexdigest(), row["preimage_sha256"])
        self.assertEqual(len(preimage), row["preimage_byte_length"])
        verify_a2a_message(row["envelope"], now=row["envelope"]["issued_at"] + 1)

    def test_golden_claim_vector_exact_bytes_signature_and_hash(self):
        data = json.loads((ROOT / "vectors" / "a2a_vectors.json").read_text(encoding="utf-8"))
        row = data["claim"]
        regenerated = sign_a2a_claim(bytes.fromhex(row["seed_hex"]), **row["input"])
        self.assertEqual(regenerated, row["envelope"])
        preimage = f"{A2A_CLAIM_DOMAIN}\n".encode("utf-8") + canonical_json_bytes(unsigned(row["envelope"]))
        self.assertEqual(hashlib.sha256(preimage).hexdigest(), row["preimage_sha256"])
        self.assertEqual(len(preimage), row["preimage_byte_length"])
        verify_a2a_claim(row["envelope"], now=row["envelope"]["issued_at"] + 1)


class A2AMessageTests(unittest.TestCase):
    def test_valid_round_trip_and_payload_digest(self):
        env = message()
        verified = verify_a2a_message(env, now=1_100, trusted_signers={DID_A})
        self.assertEqual(verified["v"], A2A_MSG_PROFILE)
        self.assertEqual(verified["auth"]["signer"], DID_A)
        self.assertEqual(verified["from"]["did"], DID_A)
        digest = hashlib.sha256(canonical_json_bytes(env["payload"])).hexdigest()
        self.assertEqual(env["payload_sha256"], digest)
        self.assertEqual(env["lineage"], [f"A@{WS}"])
        self.assertEqual(env["hop_count"], 0)
        self.assertEqual(env["max_hops"], A2A_DEFAULT_MAX_HOPS)

    def test_auto_nonce_is_unique_and_long_enough(self):
        one = message(nonce=None)
        two = message(nonce=None, message_id="msg-a-2", idempotency_key="idem-a-2")
        self.assertGreaterEqual(len(one["nonce"]), 16)
        self.assertGreaterEqual(len(two["nonce"]), 16)
        self.assertNotEqual(one["nonce"], two["nonce"])

    def test_verify_fn_injection_success_and_failure(self):
        env = message()
        calls = []

        def good_verify(signer, preimage, sig):
            calls.append((signer, preimage, sig))
            return True

        verify_a2a_message(env, now=1_100, verify_fn=good_verify)
        self.assertEqual(calls[0][0], DID_A)
        self.assertTrue(calls[0][1].startswith(f"{A2A_MSG_DOMAIN}\n".encode("utf-8")))
        with self.assertRaises(A2ASignatureError):
            verify_a2a_message(env, now=1_100, verify_fn=lambda signer, preimage, sig: False)
        with self.assertRaises(A2ASignatureError):
            verify_a2a_message(env, now=1_100, verify_fn=lambda signer, preimage, sig: 1 / 0)

    def test_tampered_payload_digest_mismatch_refused(self):
        env = message()
        bad = copy.deepcopy(env)
        bad["payload"]["text"] = "forged"
        with self.assertRaisesRegex(A2AWireError, "digest mismatch"):
            verify_a2a_message(bad, now=1_100)

    def test_tampered_payload_with_recomputed_digest_breaks_signature(self):
        env = message()
        bad = copy.deepcopy(env)
        bad["payload"]["text"] = "forged"
        bad["payload_sha256"] = hashlib.sha256(canonical_json_bytes(bad["payload"])).hexdigest()
        with self.assertRaises(A2ASignatureError):
            verify_a2a_message(bad, now=1_100)

    def test_signer_mismatch_and_untrusted_signer_refused(self):
        env = message()
        bad = copy.deepcopy(env)
        bad["auth"]["signer"] = DID_B
        with self.assertRaisesRegex(A2ASignatureError, "match"):
            verify_a2a_message(bad, now=1_100)
        with self.assertRaisesRegex(A2ASignatureError, "not trusted"):
            verify_a2a_message(env, now=1_100, trusted_signers={DID_B, DID_C})

    def test_auth_profile_and_shape_are_strict(self):
        env = message()
        for auth in (
            {"v": "wrong", "signer": DID_A, "sig": env["auth"]["sig"]},
            {"v": A2A_MSG_PROFILE, "signer": DID_A},
            {"v": A2A_MSG_PROFILE, "signer": DID_A, "sig": env["auth"]["sig"], "extra": 1},
            {"v": A2A_MSG_PROFILE, "signer": "did:web:example", "sig": env["auth"]["sig"]},
        ):
            with self.subTest(auth=auth):
                bad = copy.deepcopy(env)
                bad["auth"] = auth
                with self.assertRaises(A2ASignatureError):
                    verify_a2a_message(bad, now=1_100)

    def test_schema_missing_unknown_and_bad_scalar_fields_refused(self):
        good = message()
        for key in sorted(good):
            bad = dict(good)
            del bad[key]
            with self.subTest(missing=key):
                with self.assertRaises(A2AWireError):
                    verify_a2a_message(bad, now=1_100)
        cases = [
            ("unknown", dict(good, extra=True)),
            ("bad v", dict(good, v="other")),
            ("empty message", dict(good, message_id="")),
            ("empty conversation", dict(good, conversation_id="")),
            ("empty root", dict(good, root_task_id="")),
            ("empty parent", dict(good, parent_message_id="")),
            ("bad kind", dict(good, kind="exec")),
            ("bool hop", dict(good, hop_count=True)),
            ("negative hop", dict(good, hop_count=-1)),
            ("empty idem", dict(good, idempotency_key="")),
            ("short nonce", dict(good, nonce="short")),
            ("bad digest", dict(good, payload_sha256="A" * 64)),
            ("bad time order", dict(good, expires_at=1_000)),
        ]
        for name, bad in cases:
            with self.subTest(case=name):
                with self.assertRaises(A2AWireError):
                    verify_a2a_message(bad, now=1_100)

    def test_endpoint_lineage_and_budget_shape_refusals(self):
        good = message()
        cases = []
        bad_sender = copy.deepcopy(good)
        bad_sender["from"]["did"] = "did:web:example"
        cases.append(("bad sender did", bad_sender))
        empty_target_ws = copy.deepcopy(good)
        empty_target_ws["to"]["ws_id"] = ""
        cases.append(("empty target ws", empty_target_ws))
        bad_lineage_end = copy.deepcopy(good)
        bad_lineage_end["lineage"] = [f"other@{WS}"]
        cases.append(("lineage wrong end", bad_lineage_end))
        bad_hop_shape = copy.deepcopy(good)
        bad_hop_shape["lineage"] = ["missing-at-sign"]
        cases.append(("bad hop shape", bad_hop_shape))
        empty_lineage = copy.deepcopy(good)
        empty_lineage["lineage"] = []
        cases.append(("empty lineage", empty_lineage))
        bad_budget = copy.deepcopy(good)
        bad_budget["budget"]["max_messages"] = 0
        cases.append(("zero message budget", bad_budget))
        bad_fanout = copy.deepcopy(good)
        bad_fanout["budget"]["max_fanout"] = 0
        cases.append(("zero fanout budget", bad_fanout))
        for name, bad in cases:
            with self.subTest(case=name):
                with self.assertRaises(A2AWireError):
                    verify_a2a_message(bad, now=1_100)

    def test_hop_overflow_and_max_hops_ceiling_refused(self):
        env = message(max_hops=4)
        bad = dict(env, hop_count=5)
        with self.assertRaises(A2ALoopGuardError):
            verify_a2a_message(bad, now=1_100)
        bad_ceiling = dict(env, max_hops=A2A_MAX_HOPS_CEILING + 1)
        with self.assertRaises(A2ALoopGuardError):
            verify_a2a_message(bad_ceiling, now=1_100)
        with self.assertRaises(A2ALoopGuardError):
            message(max_hops=A2A_MAX_HOPS_CEILING + 1)
        boundary = message(max_hops=A2A_MAX_HOPS_CEILING)
        verify_a2a_message(boundary, now=1_100)

    def test_request_cycle_target_in_lineage_refused(self):
        env = message(seed=SEED_B, persona="B", target="C", lineage=[f"A@{WS}", f"B@{WS}"], hop_count=1)
        bad = copy.deepcopy(env)
        bad["to"] = endpoint("A")
        with self.assertRaisesRegex(A2ALoopGuardError, "cycle"):
            verify_a2a_message(bad, now=1_100)
        with self.assertRaises(A2ALoopGuardError):
            message(seed=SEED_B, persona="B", target="A", lineage=[f"A@{WS}", f"B@{WS}"], hop_count=1)

    def test_payload_size_ceiling_fail_closed(self):
        payload = {"subject": "large", "text": "x" * A2A_MAX_PAYLOAD_BYTES}
        with self.assertRaises(A2APayloadLimitError):
            message(payload=payload)
        env = message()
        bad = copy.deepcopy(env)
        bad["payload"] = payload
        with self.assertRaises(A2APayloadLimitError):
            verify_a2a_message(bad, now=1_100)

    def test_payload_shape_refused(self):
        for bad_payload in (
            {},
            {"subject": "s"},
            {"text": "t"},
            {"subject": "", "text": "t"},
            {"subject": "s", "text": 1},
            {"subject": "s", "text": "t", "parts": {}},
            {"subject": "s", "text": "t", "metadata": []},
            {"subject": "s", "text": "t", "extra": 1},
        ):
            with self.subTest(payload=bad_payload):
                with self.assertRaises(A2AWireError):
                    message(payload=bad_payload)

    def test_expiry_and_clock_skew_exact_bounds(self):
        env = message()
        verify_a2a_message(env, now=1_260, skew_sec=60)
        with self.assertRaisesRegex(A2AExpiryError, "expired"):
            verify_a2a_message(env, now=1_261, skew_sec=60)
        verify_a2a_message(env, now=940, skew_sec=60)
        with self.assertRaisesRegex(A2AExpiryError, "not yet valid"):
            verify_a2a_message(env, now=939, skew_sec=60)
        with self.assertRaises(A2AExpiryError):
            verify_a2a_message(env, now=float("nan"))
        with self.assertRaises(A2AExpiryError):
            verify_a2a_message(env, now=1_100, skew_sec=-1)


class A2ATransitionTests(unittest.TestCase):
    def test_valid_request_child_transition(self):
        parent = message()
        child = request_child(parent)
        verified = validate_a2a_transition(
            parent, child, conversation_msg_count=1, parent_fanout_count=0)
        self.assertEqual(verified["message_id"], child["message_id"])
        self.assertEqual(verified["hop_count"], 1)
        self.assertEqual(verified["lineage"], [f"A@{WS}", f"B@{WS}"])

    def test_valid_reply_back_to_parent_sender_allowed(self):
        parent = message()
        reply = request_child(
            parent,
            child_id="msg-b-reply",
            target="A",
            kind="reply",
        )
        verified = validate_a2a_transition(parent, reply, conversation_msg_count=1)
        self.assertEqual(verified["kind"], "reply")
        self.assertEqual(verified["to"]["persona"], "A")

    def test_transition_identity_binding_refusals(self):
        parent = message()
        child = request_child(parent)
        cases = [
            ("conversation", dict(child, conversation_id="other")),
            ("root", dict(child, root_task_id="other")),
            ("parent", dict(child, parent_message_id="other")),
        ]
        for name, bad in cases:
            with self.subTest(case=name):
                with self.assertRaises(A2AWireError):
                    validate_a2a_transition(parent, bad, conversation_msg_count=1)

    def test_request_cycle_a_to_b_to_a_refused(self):
        parent = message()
        child = request_child(parent)
        bad = copy.deepcopy(child)
        bad["to"] = endpoint("A")
        with self.assertRaises(A2ALoopGuardError):
            validate_a2a_transition(parent, bad, conversation_msg_count=1)

    def test_same_sender_retry_refused_as_cycle(self):
        parent = message()
        retry = message(
            seed=SEED_A,
            persona="A",
            target="C",
            message_id="msg-a-retry",
            parent_message_id=parent["message_id"],
            lineage=[f"A@{WS}", f"A@{WS}"],
            hop_count=1,
            idempotency_key="idem-a-retry",
        )
        with self.assertRaisesRegex(A2ALoopGuardError, "cycle"):
            validate_a2a_transition(parent, retry, conversation_msg_count=1)

    def test_request_hop_and_lineage_rules_refused(self):
        parent = message()
        bad_hop = request_child(parent, child_id="msg-bad-hop", hop_count=parent["hop_count"])
        with self.assertRaisesRegex(A2ALoopGuardError, "hop_count"):
            validate_a2a_transition(parent, bad_hop, conversation_msg_count=1)
        bad_lineage = request_child(
            parent,
            child_id="msg-bad-lineage",
            lineage=[f"B@{WS}"],
        )
        with self.assertRaisesRegex(A2ALoopGuardError, "lineage"):
            validate_a2a_transition(parent, bad_lineage, conversation_msg_count=1)

    def test_loosened_child_budget_and_max_hops_refused(self):
        parent = message()
        cases = [
            ("messages", {"budget": {"max_messages": 5, "max_fanout": 2}}),
            ("fanout", {"budget": {"max_messages": 4, "max_fanout": 3}}),
            ("hops", {"max_hops": 5}),
        ]
        for name, overrides in cases:
            with self.subTest(case=name):
                child = request_child(parent, child_id=f"msg-loose-{name}", **overrides)
                with self.assertRaises(A2ALoopGuardError):
                    validate_a2a_transition(parent, child, conversation_msg_count=1)
        tighter = request_child(
            parent,
            child_id="msg-tighter",
            budget={"max_messages": 2, "max_fanout": 1},
            max_hops=2,
        )
        validate_a2a_transition(parent, tighter, conversation_msg_count=1)

    def test_message_and_fanout_budget_overflow_refused(self):
        parent = message()
        child = request_child(parent)
        with self.assertRaisesRegex(A2ALoopGuardError, "message budget"):
            validate_a2a_transition(parent, child, conversation_msg_count=4, parent_fanout_count=0)
        with self.assertRaisesRegex(A2ALoopGuardError, "fanout budget"):
            validate_a2a_transition(parent, child, conversation_msg_count=1, parent_fanout_count=2)
        validate_a2a_transition(parent, child, conversation_msg_count=3, parent_fanout_count=1)

    def test_response_message_budget_still_enforced(self):
        parent = message()
        reply = request_child(parent, child_id="msg-reply-budget", target="A", kind="reply")
        with self.assertRaises(A2ALoopGuardError):
            validate_a2a_transition(parent, reply, conversation_msg_count=4)

    def test_response_kinds_round_trip(self):
        parent = message()
        for kind in ("ack", "nack", "cancel", "dlq"):
            with self.subTest(kind=kind):
                child = request_child(parent, child_id=f"msg-{kind}", target="A", kind=kind)
                self.assertEqual(validate_a2a_transition(parent, child, conversation_msg_count=1)["kind"], kind)

    def test_counts_must_be_nonnegative_integers(self):
        parent = message()
        child = request_child(parent)
        for kwargs in ({"conversation_msg_count": -1}, {"parent_fanout_count": -1},
                       {"conversation_msg_count": True}, {"parent_fanout_count": True}):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(A2AWireError):
                    validate_a2a_transition(parent, child, **kwargs)


class A2AClaimTests(unittest.TestCase):
    def test_valid_claim_round_trip(self):
        row = claim()
        verified = verify_a2a_claim(row, now=1_100, trusted_signers={DID_A})
        self.assertEqual(verified["v"], A2A_CLAIM_PROFILE)
        self.assertEqual(verified["claimer_did"], DID_A)
        self.assertEqual(verified["expires_at"], verified["issued_at"] + verified["lease_sec"])

    def test_claim_signer_mismatch_untrusted_and_tampering_refused(self):
        row = claim()
        bad_signer = copy.deepcopy(row)
        bad_signer["auth"]["signer"] = DID_B
        with self.assertRaises(A2ASignatureError):
            verify_a2a_claim(bad_signer, now=1_100)
        with self.assertRaises(A2ASignatureError):
            verify_a2a_claim(row, now=1_100, trusted_signers={DID_B})
        tampered = dict(row, fence_token=2)
        with self.assertRaises(A2ASignatureError):
            verify_a2a_claim(tampered, now=1_100)

    def test_claim_schema_lease_and_expiry_exactness(self):
        with self.assertRaises(A2AWireError):
            claim(lease_sec=0)
        with self.assertRaises(A2AWireError):
            claim(lease_sec=A2A_MAX_LEASE_SEC + 1)
        row = claim(lease_sec=A2A_MAX_LEASE_SEC)
        verify_a2a_claim(row, now=1_100)
        bad = dict(row, expires_at=row["expires_at"] + 1)
        with self.assertRaisesRegex(A2AWireError, r"issued_at \+ lease_sec"):
            verify_a2a_claim(bad, now=1_100)
        for key in sorted(row):
            missing = dict(row)
            del missing[key]
            with self.subTest(missing=key):
                with self.assertRaises(A2AWireError):
                    verify_a2a_claim(missing, now=1_100)

    def test_claim_expiry_and_not_yet_valid(self):
        row = claim()
        verify_a2a_claim(row, now=1_180, skew_sec=60)
        with self.assertRaisesRegex(A2AExpiryError, "expired"):
            verify_a2a_claim(row, now=1_181, skew_sec=60)
        verify_a2a_claim(row, now=940, skew_sec=60)
        with self.assertRaisesRegex(A2AExpiryError, "not yet valid"):
            verify_a2a_claim(row, now=939, skew_sec=60)

    def test_claim_verify_fn_injection(self):
        row = claim()
        verify_a2a_claim(row, now=1_100, verify_fn=lambda signer, preimage, sig: True)
        with self.assertRaises(A2ASignatureError):
            verify_a2a_claim(row, now=1_100, verify_fn=lambda signer, preimage, sig: False)

    def test_claim_winner_higher_fence_then_deterministic_tuple(self):
        low = claim(claim_id="claim-low", fence_token=1)
        high = claim(claim_id="claim-high", fence_token=2)
        self.assertIs(claim_winner(low, high), high)
        self.assertIs(claim_winner(high, low), high)

        dev_a = claim(claim_id="claim-z", claimer_device_id="device-a", fence_token=2)
        dev_b = claim(claim_id="claim-a", claimer_device_id="device-b", fence_token=2)
        self.assertIs(claim_winner(dev_a, dev_b), dev_a)
        self.assertIs(claim_winner(dev_b, dev_a), dev_a)

        id_a = claim(claim_id="claim-a", claimer_device_id="device-a", fence_token=2)
        id_z = claim(claim_id="claim-z", claimer_device_id="device-a", fence_token=2)
        self.assertIs(claim_winner(id_a, id_z), id_a)
        self.assertIs(claim_winner(id_z, id_a), id_a)

    def test_claim_winner_rejects_malformed_inputs(self):
        row = claim()
        for bad in ({}, {"fence_token": 0}, {"fence_token": 1, "claimer_device_id": "d"}):
            with self.subTest(bad=bad):
                with self.assertRaises(A2AWireError):
                    claim_winner(row, bad)


if __name__ == "__main__":
    unittest.main()
