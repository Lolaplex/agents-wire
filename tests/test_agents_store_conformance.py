"""Executable proof that spec vectors match the real agents-store ingest.

The spec package remains dependency-free. This development test discovers the
sibling checkout used by the Lolaplex suite and skips loudly if it is absent.
"""
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
STORE_SRC = REPO.parent / "agents-store" / "src"
if STORE_SRC.is_dir() and str(STORE_SRC) not in sys.path:
    sys.path.insert(0, str(STORE_SRC))

try:
    from agents_store.db import connect
    from agents_store.ingest import ingest
except Exception as exc:  # pragma: no cover - environment failure path
    connect = None
    ingest = None
    IMPORT_ERROR = exc
else:
    IMPORT_ERROR = None

from agents_oplog_spec.conformance import run_vector_file


@unittest.skipIf(connect is None, "sibling agents-store checkout unavailable")
class AgentsStoreConformanceTests(unittest.TestCase):
    def test_ingest_conformance_vectors_against_real_agents_store(self):
        stats = run_vector_file(
            lambda: connect(":memory:"),
            ingest,
            REPO / "vectors" / "ingest_conformance.json",
        )
        self.assertEqual(stats, {"vectors": 7, "steps": 16})


if __name__ == "__main__":
    unittest.main()
