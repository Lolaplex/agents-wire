"""Synced-attribute manifest schema and helpers.

A manifest is data, not code. It declares the attribute vocabulary peers use
to validate ingest and negotiate compatibility. It does not enforce write
authorization itself; ``write_class`` is a contract label that a future
signed-frame/ACL layer must bind to signer capabilities.
"""
from __future__ import annotations

import json
from importlib import resources
from pathlib import Path
from typing import Any, Mapping

from .errors import ManifestError
from .ops import never_syncable_attr

MANIFEST_SCHEMA_VERSION = 1
VALUE_TYPES = ("text", "instant", "int", "bool", "ref", "json")
CARDINALITIES = ("one", "many")
PLANES = ("core", "workspace", "user")
WRITE_CLASSES = (
    "unspecified",
    "collaborative-document",
    "owner-lifecycle",
    "execution-control",
    "user-private",
    "privileged-redaction",
)


def _err(path: str, message: str) -> ManifestError:
    return ManifestError(f"{path}: {message}")


def validate_attr_entry(value: Any, path: str = "$.attrs[i]") -> dict[str, Any]:
    if not isinstance(value, dict):
        raise _err(path, "must be an object")
    allowed = {
        "name", "value_type", "cardinality", "syncable", "plane",
        "write_class", "size_limit", "deprecated_in", "doc", "source",
    }
    required = {"name", "value_type", "cardinality", "syncable", "plane", "write_class"}
    missing = required - set(value)
    if missing:
        raise _err(path, f"missing key(s) {sorted(missing)}")
    unknown = set(value) - allowed
    if unknown:
        raise _err(path, f"unknown key(s) {sorted(unknown)}")
    row = dict(value)
    if not isinstance(row["name"], str) or not row["name"]:
        raise _err(f"{path}.name", "must be non-empty text")
    if row["value_type"] not in VALUE_TYPES:
        raise _err(f"{path}.value_type", f"must be one of {VALUE_TYPES}")
    if row["cardinality"] not in CARDINALITIES:
        raise _err(f"{path}.cardinality", "must be 'one' or 'many'")
    if not isinstance(row["syncable"], bool):
        raise _err(f"{path}.syncable", "must be boolean")
    if row["plane"] not in PLANES:
        raise _err(f"{path}.plane", f"must be one of {PLANES}")
    if row["write_class"] not in WRITE_CLASSES:
        raise _err(f"{path}.write_class", f"must be one of {WRITE_CLASSES}")
    if row.get("size_limit") is not None:
        size = row["size_limit"]
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise _err(f"{path}.size_limit", "must be null or a non-negative integer byte limit")
    if row.get("deprecated_in") is not None and not isinstance(row.get("deprecated_in"), str):
        raise _err(f"{path}.deprecated_in", "must be null or a semver string")
    if row.get("doc") is not None and not isinstance(row.get("doc"), str):
        raise _err(f"{path}.doc", "must be null or text")
    if row.get("source") is not None and not isinstance(row.get("source"), str):
        raise _err(f"{path}.source", "must be null or text")
    if never_syncable_attr(row["name"]) and row["syncable"]:
        raise _err(path, "never-sync prefix cannot be marked syncable")
    return row


def validate_manifest(value: Any) -> dict[str, Any]:
    """Validate one manifest document and return a normalized copy."""
    if not isinstance(value, dict):
        raise _err("$", "manifest must be an object")
    allowed = {"manifest", "spec_version", "attrs"}
    required = {"manifest", "spec_version", "attrs"}
    missing = required - set(value)
    if missing:
        raise _err("$", f"missing key(s) {sorted(missing)}")
    unknown = set(value) - allowed
    if unknown:
        raise _err("$", f"unknown key(s) {sorted(unknown)}")
    if value["manifest"] != "agents-oplog-attrs":
        raise _err("$.manifest", "must be 'agents-oplog-attrs'")
    if not isinstance(value["spec_version"], str) or not value["spec_version"]:
        raise _err("$.spec_version", "must be a non-empty semver string")
    rows = value["attrs"]
    if not isinstance(rows, list):
        raise _err("$.attrs", "must be an array")
    attrs = [validate_attr_entry(row, f"$.attrs[{i}]") for i, row in enumerate(rows)]
    seen: set[str] = set()
    for row in attrs:
        if row["name"] in seen:
            raise _err("$.attrs", f"duplicate attr {row['name']!r}")
        seen.add(row["name"])
    attrs.sort(key=lambda row: row["name"].encode("utf-8"))
    return {
        "manifest": "agents-oplog-attrs",
        "spec_version": value["spec_version"],
        "attrs": attrs,
    }


def load_manifest(path: str | Path) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as handle:
        return validate_manifest(json.load(handle))


def load_seed_manifest() -> dict[str, Any]:
    """Load the package-seeded extraction of core + klanker attrs."""
    text = resources.files("agents_oplog_spec").joinpath("data/seed_manifest.json").read_text(encoding="utf-8")
    return validate_manifest(json.loads(text))


def manifest_attr_map(manifest: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """Convenience lookup by attr name."""
    doc = validate_manifest(dict(manifest))
    return {row["name"]: row for row in doc["attrs"]}
