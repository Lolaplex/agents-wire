import hashlib
import json
import unittest
from pathlib import Path

from agents_oplog_spec import (
    canonical_envelope_bytes,
    canonical_json_bytes,
    parse_envelope_json,
    strict_json_loads,
    validate_v1_envelope,
    validate_v2_envelope,
)
from agents_oplog_spec.errors import CanonicalizationError, EnvelopeError

ROOT = Path(__file__).resolve().parents[1]


class CanonicalGoldenTests(unittest.TestCase):
    def test_golden_vectors_exact_bytes_and_hashes(self):
        data = json.loads((ROOT / "vectors" / "canonical_golden.json").read_text(encoding="utf-8"))
        self.assertEqual(data["profile"], "oplog-canonical-json/1")
        canonical = [v for v in data["vectors"] if v["kind"] in ("json", "envelope")]
        self.assertEqual(len(canonical), 3)
        for vector in canonical:
            with self.subTest(vector=vector["name"]):
                if vector["kind"] == "envelope":
                    actual = canonical_envelope_bytes(vector["input"])
                else:
                    actual = canonical_json_bytes(vector["input"])
                self.assertEqual(actual, vector["canonical_text"].encode("utf-8"))
                self.assertEqual(hashlib.sha256(actual).hexdigest(), vector["sha256"])
                self.assertEqual(len(actual), vector["byte_length"])

    def test_nonfinite_and_lone_surrogate_refused(self):
        with self.assertRaises(CanonicalizationError):
            canonical_json_bytes(float("nan"))
        with self.assertRaises(CanonicalizationError):
            canonical_json_bytes({"bad": "\ud800"})

    def test_canonical_envelope_requires_supported_version(self):
        with self.assertRaises(EnvelopeError):
            canonical_envelope_bytes({"v": 99})

    def test_strict_json_refuses_duplicate_keys_and_nonfinite_numbers(self):
        with self.assertRaisesRegex(CanonicalizationError, "duplicate"):
            strict_json_loads('{"a":1,"a":2}')
        with self.assertRaisesRegex(CanonicalizationError, "NaN"):
            strict_json_loads('{"a":NaN}')

    def test_parse_envelope_json(self):
        raw = b'{"v":1,"actor":"nodeA","seq":1,"hlc":"0000000017000.00000.nodeA","op":"assert","note":null,"datoms":[{"e":"e","a":"a","v":"v","added":true}]}'
        self.assertEqual(parse_envelope_json(raw)["actor"], "nodeA")


class EnvelopeTests(unittest.TestCase):
    def valid_v1(self):
        return {
            "v": 1,
            "actor": "nodeA",
            "seq": 1,
            "hlc": "0000000017000.00000.nodeA",
            "op": "assert",
            "note": None,
            "datoms": [{"e": "e", "a": "test:title", "v": "x", "added": True}],
        }

    def test_valid_v1_round_trip(self):
        row = validate_v1_envelope(self.valid_v1())
        self.assertEqual(row["op"], "assert")
        self.assertEqual(row["datoms"][0]["added"], True)

    def test_malformed_v1_is_loud(self):
        bad = self.valid_v1()
        bad["datoms"] = [{"e": "e", "a": "a", "v": "v", "added": "true"}]
        with self.assertRaisesRegex(EnvelopeError, "added"):
            validate_v1_envelope(bad)
        extra = self.valid_v1()
        extra["unsigned"] = True
        with self.assertRaisesRegex(EnvelopeError, "unknown"):
            validate_v1_envelope(extra)

    def test_empty_non_scrub_datoms_refused(self):
        bad = self.valid_v1()
        bad["datoms"] = []
        with self.assertRaisesRegex(EnvelopeError, "non-scrub"):
            validate_v1_envelope(bad)

    def test_v2_event_validation(self):
        env = {
            "v": 2,
            "actor": "nodeA",
            "seq": 2,
            "hlc": "0000000017000.00000.nodeA",
            "op": "events",
            "note": None,
            "events": [{
                "session": "s", "type": "message", "ts": "2024-01-01T00:00:00Z",
                "sync_scope": "workspace", "origin_class": "first_party",
                "event_id": "evt",
            }],
        }
        self.assertEqual(validate_v2_envelope(env)["events"][0]["event_id"], "evt")
        env["events"][0]["origin_class"] = "imported"
        with self.assertRaisesRegex(EnvelopeError, "first_party"):
            validate_v2_envelope(env)


if __name__ == "__main__":
    unittest.main()
