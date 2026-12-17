"""Development provenance test for the seeded klanker attr extraction."""
import ast
import unittest
from pathlib import Path

from agents_wire.manifest import load_seed_manifest

REPO = Path(__file__).resolve().parents[1]
KLANKER_SRC = REPO.parent / "klanker" / "src" / "klanker"


def _assigned_dicts(path: Path, names: set[str]) -> dict[str, dict]:
    if not path.is_file():
        return {}
    out = {}
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id in names:
                    out[target.id] = ast.literal_eval(node.value)
    return out


@unittest.skipUnless((KLANKER_SRC / "store_domains.py").is_file(), "sibling klanker checkout unavailable")
class ManifestExtractionTests(unittest.TestCase):
    def test_seed_manifest_contains_exact_klanker_domain_attr_data(self):
        msg = _assigned_dicts(KLANKER_SRC / "msgsync.py", {"MSG_ATTRS"})["MSG_ATTRS"]
        parts = _assigned_dicts(KLANKER_SRC / "store_domains.py", {
            "MIGRATE_ATTRS", "NOTIF_ATTRS", "NOTIF_PREF_ATTRS", "MAP_ATTRS",
            "BOARD_ATTRS", "INBOX_ATTRS", "UFILE_ATTRS", "STATE_ATTRS", "ARTIFACT_ATTRS",
            "SCHED_RUN_ATTRS", "A2A_ATTRS", "SIGNER_REV_ATTRS", "FLEET_KEY_ATTRS", "USER_KEY_ATTRS",
        })
        expected = dict(msg)
        for rows in parts.values():
            expected.update(rows)
        actual = {
            row["name"]: (row["value_type"], row["cardinality"])
            for row in load_seed_manifest()["attrs"]
        }
        for name, spec in expected.items():
            self.assertEqual(actual.get(name), spec, name)
        self.assertIn(len(expected), (120, 129))
        self.assertEqual(len(actual), 145)  # 129 klanker attrs + 16 agents-store core attrs


if __name__ == "__main__":
    unittest.main()
