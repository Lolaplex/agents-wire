"""Signed snapshot/floor contract tests."""
import unittest

from agents_wire._keys import did_from_secret
from agents_wire.errors import SnapshotError, WireError
from agents_wire.snapshot import (
    SNAPSHOT_SCHEMA,
    build_snapshot_envelope,
    compute_datoms_digest,
    verify_snapshot,
)

SIGNER_SEED = bytes(range(32))
OTHER_SEED = bytes(range(32, 64))
SIGNER_DID = did_from_secret(SIGNER_SEED)
OTHER_DID = did_from_secret(OTHER_SEED)


def datoms():
    return [
        {"e": "e2", "a": "title", "v": "z", "added": True},
        {"e": "e1", "a": "title", "v": "a", "added": True},
        {"e": "e1", "a": "title", "v": "a", "added": False},
    ]


def snapshot(**overrides):
    kwargs = {
        "plane": "workspace",
        "plane_id": "ws-alpha",
        "floor_ord": 3,
        "head_ord": 9,
        "datoms": datoms(),
        "origin_host_id": "host-a",
        "issued_at": 1_000,
    }
    kwargs.update(overrides)
    return build_snapshot_envelope(SIGNER_SEED, **kwargs)


def tamper_sig(row):
    out = dict(row)
    out["sig"] = ("B" if row["sig"][0] == "A" else "A") + row["sig"][1:]
    return out


class DatomsDigestTests(unittest.TestCase):
    def test_input_order_does_not_change_digest(self):
        rows = datoms()
        self.assertEqual(compute_datoms_digest(rows), compute_datoms_digest(list(reversed(rows))))
        self.assertEqual(len(compute_datoms_digest(rows)), 64)

    def test_state_change_changes_digest(self):
        changed = datoms()
        changed[0] = dict(changed[0], v="other")
        self.assertNotEqual(compute_datoms_digest(datoms()), compute_datoms_digest(changed))

    def test_malformed_datoms_refused(self):
        for rows in (
            [{"e": "e", "a": "a", "v": "v"}],
            [{"e": "e", "a": "a", "v": "v", "added": 1}],
            [{"e": "e", "a": "a", "v": "v", "added": True, "extra": 1}],
        ):
            with self.subTest(rows=rows):
                with self.assertRaises(SnapshotError):
                    compute_datoms_digest(rows)


class SnapshotTests(unittest.TestCase):
    def test_round_trip(self):
        row = snapshot()
        verified = verify_snapshot(
            row,
            list(reversed(datoms())),
            trusted_signers={SIGNER_DID},
            expected_plane="workspace",
            expected_plane_id="ws-alpha",
            min_head_ord=9,
        )
        self.assertEqual(verified["schema"], SNAPSHOT_SCHEMA)
        self.assertEqual(verified["signer_did"], SIGNER_DID)
        self.assertEqual(verified["datom_count"], 3)

    def test_build_shape_refusals(self):
        for kwargs in (
            {"plane": "core"},
            {"floor_ord": 10, "head_ord": 9},
            {"floor_ord": -1},
            {"head_ord": True},
            {"plane_id": ""},
            {"origin_host_id": ""},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(SnapshotError):
                    snapshot(**kwargs)
        with self.assertRaises(SnapshotError):
            build_snapshot_envelope(
                b"short", plane="workspace", plane_id="ws", floor_ord=0,
                head_ord=0, datoms=datoms(), origin_host_id="host")

    def test_verify_shape_refusals(self):
        good = snapshot()
        cases = [
            ("bad schema", dict(good, schema="other")),
            ("bad plane", dict(good, plane="core")),
            ("floor above head", dict(good, floor_ord=10)),
            ("negative count", dict(good, datom_count=-1)),
            ("upper digest", dict(good, datoms_sha256="A" * 64)),
            ("bad signer", dict(good, signer_did="did:web:x")),
            ("unknown", dict(good, extra=1)),
        ]
        for name, bad in cases:
            with self.subTest(name=name):
                with self.assertRaises(SnapshotError):
                    verify_snapshot(bad, datoms())
        for key in set(good):
            bad = dict(good)
            del bad[key]
            with self.subTest(name=f"missing {key}"):
                with self.assertRaises(SnapshotError):
                    verify_snapshot(bad, datoms())

    def test_plane_head_trust_refusals(self):
        row = snapshot()
        cases = [
            ("plane", {"expected_plane": "user"}),
            ("plane id", {"expected_plane_id": "ws-beta"}),
            ("minimum head", {"min_head_ord": 10}),
            ("trusted signer", {"trusted_signers": {OTHER_DID}}),
        ]
        for name, kwargs in cases:
            with self.subTest(name=name):
                with self.assertRaises(SnapshotError):
                    verify_snapshot(row, datoms(), **kwargs)

    def test_count_and_digest_mismatch_refused(self):
        row = snapshot()
        with self.assertRaisesRegex(SnapshotError, "count"):
            verify_snapshot(dict(row, datom_count=2), datoms())
        changed = datoms()
        changed[0] = dict(changed[0], v="changed")
        with self.assertRaisesRegex(SnapshotError, "sha256|state"):
            verify_snapshot(row, changed)
        with self.assertRaises(SnapshotError):
            verify_snapshot(dict(row, datoms_sha256="0" * 64), datoms())

    def test_tampered_signature_or_signed_field_refused(self):
        row = snapshot()
        for bad in (tamper_sig(row), dict(row, floor_ord=4), dict(row, plane_id="ws-beta")):
            with self.subTest(bad=bad):
                with self.assertRaises(SnapshotError):
                    verify_snapshot(bad, datoms())

    def test_wire_error_subclass(self):
        self.assertTrue(issubclass(SnapshotError, WireError))


if __name__ == "__main__":
    unittest.main()
