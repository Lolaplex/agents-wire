"""Development provenance test for the seeded klanker attr extraction."""
import ast
import unittest
from pathlib import Path

from agents_wire.manifest import load_seed_manifest

REPO = Path(__file__).resolve().parents[1]
KLANKER_SRC = REPO.parent / "klanker" / "src" / "klanker"
AGENTS_STORE_DOMAINS = REPO.parent / "agents-store" / "src" / "agents_store" / "domains.py"


def _assigned_dicts(path: Path, names: set[str]) -> dict[str, dict]:
    if not path.is_file():
        return {}
    out = {}
    for node in ast.parse(path.read_text(encoding="utf-8-sig")).body:
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, ast.AnnAssign):
            targets = [node.target]
        else:
            continue
        for target in targets:
            if isinstance(target, ast.Name) and target.id in names:
                out[target.id] = ast.literal_eval(node.value)
    return out


def _canonical_domain_dicts(names: set[str]) -> dict[str, dict]:
    direct = _assigned_dicts(KLANKER_SRC / "store_domains.py", names)
    if direct:
        return direct
    return _assigned_dicts(AGENTS_STORE_DOMAINS, names)


@unittest.skipUnless(
    (KLANKER_SRC / "store_domains.py").is_file() or AGENTS_STORE_DOMAINS.is_file(),
    "sibling klanker/agents-store checkout unavailable",
)
class ManifestExtractionTests(unittest.TestCase):
    def test_seed_manifest_contains_exact_klanker_domain_attr_data(self):
        msg_rows = _assigned_dicts(KLANKER_SRC / "msgsync.py", {"MSG_ATTRS"})
        if "MSG_ATTRS" not in msg_rows:
            msg_rows = _assigned_dicts(AGENTS_STORE_DOMAINS, {"MSG_ATTRS"})
        parts = _canonical_domain_dicts({
            "MIGRATE_ATTRS", "NOTIF_ATTRS", "NOTIF_PREF_ATTRS", "MAP_ATTRS",
            "BOARD_ATTRS", "INBOX_ATTRS", "UFILE_ATTRS", "STATE_ATTRS", "ARTIFACT_ATTRS",
            "SCHED_RUN_ATTRS", "A2A_ATTRS", "SIGNER_REV_ATTRS", "FLEET_KEY_ATTRS", "USER_KEY_ATTRS",
            "MISSION_ATTRS", "NEEDS_YOU_ATTRS", "USER_DEVICE_ATTRS", "USER_WS_ATTRS",
            "WS_MEMBER_ATTRS", "USER_SPECIALIST_ATTRS", "CHAT_SESSION_ATTRS", "CHAT_MSG_ATTRS",
        })
        if "MSG_ATTRS" not in msg_rows or not parts:
            self.skipTest("canonical domain attr source unavailable")
        expected = dict(msg_rows["MSG_ATTRS"])
        for rows in parts.values():
            expected.update(rows)
        actual = {
            row["name"]: (row["value_type"], row["cardinality"])
            for row in load_seed_manifest()["attrs"]
        }
        for name, spec in expected.items():
            self.assertEqual(actual.get(name), spec, name)
        self.assertGreaterEqual(len(expected), 120)
        self.assertEqual(len(actual), len(expected) + 16)  # klanker attrs + agents-store core attrs

    def test_own1_seed_rows_have_plane_and_write_class_contracts(self):
        rows = load_seed_manifest()["attrs"]
        expectations = {
            "user_device:": (9, "user", "owner-lifecycle"),
            "user_ws:": (6, "user", "owner-lifecycle"),
            "ws_member:": (6, "workspace", "owner-lifecycle"),
            "user_specialist:": (7, "user", "user-private"),
            "chat_session:": (6, "user", "user-private"),
            "chat_msg:": (8, "user", "user-private"),
        }
        for prefix, (count, plane, write_class) in expectations.items():
            matches = [row for row in rows if row["name"].startswith(prefix)]
            self.assertEqual(len(matches), count, prefix)
            for row in matches:
                self.assertEqual((row["plane"], row["write_class"]), (plane, write_class), row["name"])
                self.assertTrue(row["syncable"], row["name"])


if __name__ == "__main__":
    unittest.main()
