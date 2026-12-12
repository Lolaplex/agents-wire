"""Machine-readable conformance-vector runner.

Vectors are JSON documents. The runner is persistence-agnostic: callers pass
a ``connect()`` factory returning a DB-API connection already bootstrapped
with the agents-store schema plus an ``ingest`` callable. The spec itself has
no SQLite implementation. The bundled test wires this runner to the sibling
``agents-store`` checkout when available.

Vector shape::

  {
    "name": "same-ord cardinality collapse",
    "attrs": [{"name":"test:title", "value_type":"text", "cardinality":"one"}],
    "steps": [
      {"op": {"actor":"nodeA", "seq":1, "hlc":"...", "op":"assert",
              "note":null, "datoms":[...]},
       "expect": {"applied":1, "dupes":0, "refused":1},
       "current": [{"e":"ent","a":"test:title","v":"beta"}],
       "refusal_reasons": ["card_one_same_ord"]
      }
    ]
  }

``attrs`` insertions are deliberately raw schema setup; conformance is about
remote ingest behavior after registry negotiation/catch-up, not about the
manifest installer.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable, Iterable

from .envelope import validate_v1_envelope
from .errors import EnvelopeError, OplogSpecError


class ConformanceFailure(AssertionError):
    """A vector outcome diverged from the implementation under test."""


def load_vectors(path: str | Path) -> list[dict[str, Any]]:
    with open(path, "r", encoding="utf-8") as handle:
        data = json.load(handle)
    if isinstance(data, dict) and isinstance(data.get("vectors"), list):
        return data["vectors"]
    if isinstance(data, list):
        return data
    raise OplogSpecError("vector file must be a list or {vectors:[...]}")


def _insert_attrs(conn, attrs: Iterable[dict[str, Any]]) -> None:
    for row in attrs or []:
        conn.execute(
            "INSERT OR REPLACE INTO attr (name, value_type, cardinality, syncable, doc)"
            " VALUES (?, ?, ?, ?, ?)",
            (
                row["name"], row.get("value_type", "text"),
                row.get("cardinality", "one"),
                1 if row.get("syncable", True) else 0,
                row.get("doc", "conformance vector attr"),
            ),
        )


def _datoms(rows: Iterable[dict[str, Any]]) -> list[tuple[str, str, str, bool]]:
    return [(row["e"], row["a"], row["v"], bool(row["added"])) for row in rows]


def _current(conn) -> list[dict[str, str]]:
    rows = conn.execute("SELECT e, a, v FROM v_current ORDER BY e, a, v").fetchall()
    return [{"e": e, "a": a, "v": v} for e, a, v in rows]


def _refusal_reasons(conn) -> list[str]:
    return [r[0] for r in conn.execute("SELECT reason FROM refusal ORDER BY id")]


def _check_equal(vector: str, step_index: int, field: str, actual, expected) -> None:
    if actual != expected:
        raise ConformanceFailure(
            f"{vector} step {step_index} {field}: expected {expected!r}, got {actual!r}"
        )


def run_vector(conn, ingest: Callable[..., Any], vector: dict[str, Any]) -> None:
    """Run one vector against an agents-store-compatible ingest implementation."""
    name = str(vector.get("name") or "<unnamed>")
    _insert_attrs(conn, vector.get("attrs", []))
    for index, step in enumerate(vector.get("steps", []), 1):
        if "register_attrs" in step:
            _insert_attrs(conn, step["register_attrs"])
        if "expect_envelope_error" in step:
            try:
                validate_v1_envelope(step["op"])
            except EnvelopeError as exc:
                fragment = str(step["expect_envelope_error"])
                if fragment not in str(exc):
                    raise ConformanceFailure(
                        f"{name} step {index}: expected envelope error containing "
                        f"{fragment!r}, got {exc!r}"
                    ) from exc
            else:
                raise ConformanceFailure(f"{name} step {index}: malformed envelope was accepted")
            continue
        op = validate_v1_envelope(step["op"])
        result = ingest(
            conn,
            op["actor"],
            op["seq"],
            op["hlc"],
            _datoms(op["datoms"]),
            op=op["op"],
            note=op["note"],
        )
        expect = step.get("expect", {})
        for field in ("applied", "dupes", "refused"):
            if field in expect:
                _check_equal(name, index, field, int(getattr(result, field)), int(expect[field]))
        if "current" in step:
            expected_current = sorted(step["current"], key=lambda r: (r["e"], r["a"], r["v"]))
            _check_equal(name, index, "current", _current(conn), expected_current)
        if "refusal_reasons" in step:
            _check_equal(name, index, "refusal_reasons", _refusal_reasons(conn), step["refusal_reasons"])


def run_vector_file(conn_factory: Callable[[], Any], ingest: Callable[..., Any], path: str | Path) -> dict[str, int]:
    """Run every vector in a file using a fresh connection per vector."""
    stats = {"vectors": 0, "steps": 0}
    for vector in load_vectors(path):
        conn = conn_factory()
        try:
            run_vector(conn, ingest, vector)
            stats["vectors"] += 1
            stats["steps"] += len(vector.get("steps", []))
        finally:
            close = getattr(conn, "close", None)
            if close is not None:
                close()
    return stats
