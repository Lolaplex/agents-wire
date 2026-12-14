"""Signed snapshot and compaction-floor wire profile."""
from __future__ import annotations

import hashlib
import time
from typing import Any, Iterable, Mapping

from ._keys import did_from_secret, sign_ed25519, validate_did_key, verify_ed25519_did
from .canon import canonical_datoms, canonical_json_bytes
from .envelope import parse_datom
from .errors import SnapshotError, WireError

SNAPSHOT_SCHEMA = "snapshot-ed25519/1"
SNAPSHOT_DOMAIN = b"lolaplex:snapshot:v1\n"
PLANES = ("workspace", "user")

_SNAPSHOT_KEYS = {
    "schema", "plane", "plane_id", "floor_ord", "head_ord", "datom_count",
    "datoms_sha256", "origin_host_id", "signer_did", "issued_at", "sig",
}


def _err(path: str, message: str) -> SnapshotError:
    return SnapshotError(f"{path}: {message}")


def _nonnegative_int(value: Any, path: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise _err(path, "must be a non-negative integer")
    return value


def _nonempty_text(value: Any, path: str) -> str:
    if not isinstance(value, str) or not value:
        raise _err(path, "must be non-empty text")
    return value


def _contains(container: Any, value: str, path: str) -> bool:
    if isinstance(container, str):
        return container == value
    try:
        return value in container
    except TypeError as exc:
        raise _err(path, "must be a collection of exact strings") from exc


def _normalized_datoms(datoms: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    try:
        rows = [parse_datom(dict(row), f"$.datoms[{i}]") for i, row in enumerate(datoms)]
        return canonical_datoms(rows)
    except WireError as exc:
        raise SnapshotError(f"$.datoms: {exc}") from exc
    except (TypeError, ValueError) as exc:
        raise SnapshotError("$.datoms: must be an iterable of datom objects") from exc


def _canonical_or_error(value: Any) -> bytes:
    try:
        return canonical_json_bytes(value)
    except WireError as exc:
        raise SnapshotError(f"$: value is not canonical JSON: {exc}") from exc


def compute_datoms_digest(datoms: Iterable[Mapping[str, Any]]) -> str:
    """Canonical state digest for wire datoms, independent of input order."""
    rows = _normalized_datoms(datoms)
    return hashlib.sha256(_canonical_or_error(rows)).hexdigest()


def _validate_shape(envelope: Any) -> dict[str, Any]:
    if not isinstance(envelope, dict):
        raise _err("$", "must be a JSON object")
    missing = _SNAPSHOT_KEYS - set(envelope)
    if missing:
        raise _err("$", f"missing required key(s) {sorted(missing)}")
    unknown = set(envelope) - _SNAPSHOT_KEYS
    if unknown:
        raise _err("$", f"unknown key(s) {sorted(unknown)}")
    out = dict(envelope)
    if out["schema"] != SNAPSHOT_SCHEMA:
        raise _err("$.schema", f"must be {SNAPSHOT_SCHEMA!r}")
    if out["plane"] not in PLANES:
        raise _err("$.plane", "must be 'workspace' or 'user'")
    _nonempty_text(out["plane_id"], "$.plane_id")
    floor_ord = _nonnegative_int(out["floor_ord"], "$.floor_ord")
    head_ord = _nonnegative_int(out["head_ord"], "$.head_ord")
    if floor_ord > head_ord:
        raise _err("$.floor_ord", "must be <= head_ord")
    _nonnegative_int(out["datom_count"], "$.datom_count")
    digest = out["datoms_sha256"]
    if not isinstance(digest, str) or len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
        raise _err("$.datoms_sha256", "must be lowercase 64-hex SHA-256 text")
    _nonempty_text(out["origin_host_id"], "$.origin_host_id")
    validate_did_key(out["signer_did"], SnapshotError, "$.signer_did")
    _nonnegative_int(out["issued_at"], "$.issued_at")
    if not isinstance(out["sig"], str):
        raise _err("$.sig", "must be unpadded base64url text")
    return out


def _unsigned(envelope: Mapping[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in envelope.items() if key != "sig"}


def build_snapshot_envelope(
    secret_key_bytes: bytes,
    *,
    plane: str,
    plane_id: str,
    floor_ord: int,
    head_ord: int,
    datoms: Iterable[Mapping[str, Any]],
    origin_host_id: str,
    issued_at: int | None = None,
) -> dict[str, Any]:
    """Build and sign a snapshot header binding floor, head, and canonical state."""
    if plane not in PLANES:
        raise _err("plane", "must be 'workspace' or 'user'")
    if not isinstance(floor_ord, int) or isinstance(floor_ord, bool) or not isinstance(head_ord, int) or isinstance(head_ord, bool):
        raise _err("floor_ord/head_ord", "must be integers")
    if not 0 <= floor_ord <= head_ord:
        raise _err("floor_ord", "must satisfy 0 <= floor_ord <= head_ord")
    if issued_at is None:
        issued_at = int(time.time())
    rows = _normalized_datoms(datoms)
    header: dict[str, Any] = {
        "schema": SNAPSHOT_SCHEMA,
        "plane": plane,
        "plane_id": plane_id,
        "floor_ord": floor_ord,
        "head_ord": head_ord,
        "datom_count": len(rows),
        "datoms_sha256": compute_datoms_digest(rows),
        "origin_host_id": origin_host_id,
        "signer_did": did_from_secret(secret_key_bytes, SnapshotError),
        "issued_at": issued_at,
    }
    shape = dict(header, sig="A" * 86)
    _validate_shape(shape)
    preimage = SNAPSHOT_DOMAIN + _canonical_or_error(header)
    header["sig"] = sign_ed25519(secret_key_bytes, preimage, SnapshotError)
    return header


def verify_snapshot(
    envelope: Any,
    datoms: Iterable[Mapping[str, Any]],
    *,
    trusted_signers=None,
    expected_plane: str | None = None,
    expected_plane_id: str | None = None,
    min_head_ord: int | None = None,
) -> dict[str, Any]:
    """Validate a signed snapshot header against the exact supplied datom state."""
    out = _validate_shape(envelope)
    if expected_plane is not None and out["plane"] != expected_plane:
        raise _err("$.plane", "plane mismatch")
    if expected_plane_id is not None and out["plane_id"] != expected_plane_id:
        raise _err("$.plane_id", "plane id mismatch")
    if min_head_ord is not None:
        _nonnegative_int(min_head_ord, "min_head_ord")
        if out["head_ord"] < min_head_ord:
            raise _err("$.head_ord", "snapshot head is below the required floor")
    if trusted_signers is not None and not _contains(trusted_signers, out["signer_did"], "trusted_signers"):
        raise _err("$.signer_did", "snapshot signer is not trusted")
    rows = _normalized_datoms(datoms)
    if out["datom_count"] != len(rows):
        raise _err("$.datom_count", "does not match supplied datom count")
    if out["datoms_sha256"] != compute_datoms_digest(rows):
        raise _err("$.datoms_sha256", "does not match supplied canonical datom state")
    preimage = SNAPSHOT_DOMAIN + _canonical_or_error(_unsigned(out))
    verify_ed25519_did(out["signer_did"], preimage, out["sig"], SnapshotError)
    return out
