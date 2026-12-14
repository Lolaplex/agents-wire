"""Signed workspace grants and signed remote dispatch envelopes."""
from __future__ import annotations

import hashlib
import math
import time
import uuid
from typing import Any, Mapping

from ._keys import did_from_secret, sign_ed25519, validate_did_key, verify_ed25519_did
from .canon import canonical_json_bytes
from .errors import DispatchError, GrantError, WireError

GRANT_SCHEMA = "ws-grant-ed25519/1"
GRANT_DOMAIN = b"lolaplex:ws-grant:v1\n"
DISPATCH_SCHEMA = "dispatch-ed25519/1"
DISPATCH_DOMAIN = b"lolaplex:dispatch:v1\n"

GRANT_ROLES = ("host", "guest", "member")
DISPATCH_ACTIONS = ("turn", "query", "lease_acquire", "lease_renew", "lease_release")

_GRANT_REQUIRED = {
    "schema", "ws_id", "issuer_did", "issuer_device_id", "subject_did",
    "role", "issued_at", "exp", "jti", "sig",
}
_GRANT_ALLOWED = _GRANT_REQUIRED | {"min_ord"}
_DISPATCH_KEYS = {
    "schema", "action", "ws_id", "session_id", "caller_device_id", "caller_did",
    "target_device_id", "payload_sha256", "issued_at", "exp", "nonce", "sig",
}


def _err(path: str, message: str, error_type):
    return error_type(f"{path}: {message}")


def _exact_keys(obj: Mapping[str, Any], allowed: set[str], required: set[str], path: str, error_type) -> None:
    missing = required - set(obj)
    if missing:
        raise _err(path, f"missing required key(s) {sorted(missing)}", error_type)
    unknown = set(obj) - allowed
    if unknown:
        raise _err(path, f"unknown key(s) {sorted(unknown)}", error_type)


def _nonempty_text(value: Any, path: str, error_type) -> str:
    if not isinstance(value, str) or not value:
        raise _err(path, "must be non-empty text", error_type)
    return value


def _int_at_least(value: Any, path: str, minimum: int, error_type) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
        raise _err(path, f"must be an integer >= {minimum}", error_type)
    return value


def _object(value: Any, path: str, error_type) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise _err(path, "must be a JSON object", error_type)
    return value


def _contains(container: Any, value: str, path: str, error_type) -> bool:
    if isinstance(container, str):
        return container == value
    try:
        return value in container
    except TypeError as exc:
        raise _err(path, "must be a collection of exact strings", error_type) from exc


def _validate_time_pair(obj: Mapping[str, Any], error_type) -> tuple[int, int]:
    issued_at = _int_at_least(obj.get("issued_at"), "$.issued_at", 0, error_type)
    exp = _int_at_least(obj.get("exp"), "$.exp", 0, error_type)
    if exp <= issued_at:
        raise _err("$.exp", "must be greater than issued_at", error_type)
    return issued_at, exp


def _validate_grant_shape(grant: Any) -> dict[str, Any]:
    obj = _object(grant, "$", GrantError)
    _exact_keys(obj, _GRANT_ALLOWED, _GRANT_REQUIRED, "$", GrantError)
    if obj["schema"] != GRANT_SCHEMA:
        raise _err("$.schema", f"must be {GRANT_SCHEMA!r}", GrantError)
    out = dict(obj)
    _nonempty_text(out["ws_id"], "$.ws_id", GrantError)
    validate_did_key(out["issuer_did"], GrantError, "$.issuer_did")
    _nonempty_text(out["issuer_device_id"], "$.issuer_device_id", GrantError)
    if out["subject_did"] != "*":
        validate_did_key(out["subject_did"], GrantError, "$.subject_did")
    if out["role"] not in GRANT_ROLES:
        raise _err("$.role", f"must be one of {GRANT_ROLES}", GrantError)
    _validate_time_pair(out, GrantError)
    _nonempty_text(out["jti"], "$.jti", GrantError)
    if "min_ord" in out:
        _int_at_least(out["min_ord"], "$.min_ord", 0, GrantError)
    if not isinstance(out["sig"], str):
        raise _err("$.sig", "must be unpadded base64url text", GrantError)
    return out


def _unsigned(obj: Mapping[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in obj.items() if key != "sig"}


def _canonical_or_error(obj: Mapping[str, Any], error_type) -> bytes:
    try:
        return canonical_json_bytes(dict(obj))
    except WireError as exc:
        raise error_type(f"$: payload is not canonical JSON: {exc}") from exc


def sign_ws_grant(
    secret_key_bytes: bytes,
    *,
    ws_id: str,
    issuer_device_id: str,
    subject_did: str,
    role: str = "member",
    ttl_seconds: int = 3600,
    issued_at: int | None = None,
    jti: str | None = None,
    min_ord: int | None = None,
) -> dict[str, Any]:
    """Mint and sign one workspace grant."""
    if issued_at is None:
        issued_at = int(time.time())
    issued_at = _int_at_least(issued_at, "issued_at", 0, GrantError)
    _int_at_least(ttl_seconds, "ttl_seconds", 1, GrantError)
    issuer_did = did_from_secret(secret_key_bytes, GrantError)
    payload: dict[str, Any] = {
        "schema": GRANT_SCHEMA,
        "ws_id": ws_id,
        "issuer_did": issuer_did,
        "issuer_device_id": issuer_device_id,
        "subject_did": subject_did,
        "role": role,
        "issued_at": issued_at,
        "exp": issued_at + ttl_seconds,
        "jti": jti if jti is not None else uuid.uuid4().hex,
    }
    if min_ord is not None:
        payload["min_ord"] = min_ord
    # Shape-check before signing so a signer never emits a malformed grant.
    shape = dict(payload, sig="A" * 86)
    _validate_grant_shape(shape)
    preimage = GRANT_DOMAIN + _canonical_or_error(payload, GrantError)
    payload["sig"] = sign_ed25519(secret_key_bytes, preimage, GrantError)
    return payload


def verify_ws_grant(
    grant: Any,
    *,
    now: int | float | None = None,
    clock_skew: int | float = 60,
    expected_ws_id: str | None = None,
    expected_subject_did: str | None = None,
    trusted_issuers=None,
    revoked_jtis=None,
    allowed_roles=None,
) -> dict[str, Any]:
    """Validate trust, time, revocation, and signature for a workspace grant."""
    out = _validate_grant_shape(grant)
    if now is None:
        now = time.time()
    if not isinstance(now, (int, float)) or isinstance(now, bool) or not math.isfinite(now):
        raise _err("now", "must be finite numeric unix epoch seconds", GrantError)
    if (not isinstance(clock_skew, (int, float)) or isinstance(clock_skew, bool)
            or not math.isfinite(clock_skew) or clock_skew < 0):
        raise _err("clock_skew", "must be a finite non-negative number", GrantError)
    if now - clock_skew > out["exp"]:
        raise _err("$.exp", "grant is expired", GrantError)
    if out["issued_at"] > now + clock_skew:
        raise _err("$.issued_at", "grant is not yet valid", GrantError)
    if expected_ws_id is not None and out["ws_id"] != expected_ws_id:
        raise _err("$.ws_id", "workspace id mismatch", GrantError)
    if expected_subject_did is not None and out["subject_did"] != "*" and out["subject_did"] != expected_subject_did:
        raise _err("$.subject_did", "subject DID mismatch", GrantError)
    if trusted_issuers is not None and not _contains(trusted_issuers, out["issuer_did"], "trusted_issuers", GrantError):
        raise _err("$.issuer_did", "issuer is not trusted", GrantError)
    if revoked_jtis is not None and _contains(revoked_jtis, out["jti"], "revoked_jtis", GrantError):
        raise _err("$.jti", "grant identifier is revoked", GrantError)
    if allowed_roles is not None and not _contains(allowed_roles, out["role"], "allowed_roles", GrantError):
        raise _err("$.role", "role is not allowed", GrantError)
    preimage = GRANT_DOMAIN + _canonical_or_error(_unsigned(out), GrantError)
    verify_ed25519_did(out["issuer_did"], preimage, out["sig"], GrantError)
    return out


def payload_digest(payload: Mapping[str, Any]) -> str:
    """SHA-256 over exact canonical JSON bytes of a dispatch payload."""
    if not isinstance(payload, Mapping):
        raise DispatchError("payload: must be a JSON object")
    try:
        canonical = canonical_json_bytes(dict(payload))
    except WireError as exc:
        raise DispatchError(f"payload: {exc}") from exc
    return hashlib.sha256(canonical).hexdigest()


def _validate_dispatch_shape(envelope: Any) -> dict[str, Any]:
    obj = _object(envelope, "$", DispatchError)
    _exact_keys(obj, _DISPATCH_KEYS, _DISPATCH_KEYS, "$", DispatchError)
    if obj["schema"] != DISPATCH_SCHEMA:
        raise _err("$.schema", f"must be {DISPATCH_SCHEMA!r}", DispatchError)
    out = dict(obj)
    if out["action"] not in DISPATCH_ACTIONS:
        raise _err("$.action", f"must be one of {DISPATCH_ACTIONS}", DispatchError)
    for key in ("ws_id", "session_id", "caller_device_id", "target_device_id", "nonce"):
        _nonempty_text(out[key], f"$.{key}", DispatchError)
    validate_did_key(out["caller_did"], DispatchError, "$.caller_did")
    digest = out["payload_sha256"]
    if not isinstance(digest, str) or len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
        raise _err("$.payload_sha256", "must be lowercase 64-hex SHA-256 text", DispatchError)
    _validate_time_pair(out, DispatchError)
    if not isinstance(out["sig"], str):
        raise _err("$.sig", "must be unpadded base64url text", DispatchError)
    return out


def sign_dispatch(
    secret_key_bytes: bytes,
    *,
    action: str,
    ws_id: str,
    session_id: str,
    caller_device_id: str,
    target_device_id: str,
    payload: Mapping[str, Any],
    ttl_seconds: int = 120,
    issued_at: int | None = None,
    nonce: str | None = None,
) -> dict[str, Any]:
    """Mint and sign one remote dispatch/lease envelope."""
    if issued_at is None:
        issued_at = int(time.time())
    issued_at = _int_at_least(issued_at, "issued_at", 0, DispatchError)
    _int_at_least(ttl_seconds, "ttl_seconds", 1, DispatchError)
    caller_did = did_from_secret(secret_key_bytes, DispatchError)
    body: dict[str, Any] = {
        "schema": DISPATCH_SCHEMA,
        "action": action,
        "ws_id": ws_id,
        "session_id": session_id,
        "caller_device_id": caller_device_id,
        "caller_did": caller_did,
        "target_device_id": target_device_id,
        "payload_sha256": payload_digest(payload),
        "issued_at": issued_at,
        "exp": issued_at + ttl_seconds,
        "nonce": nonce if nonce is not None else uuid.uuid4().hex,
    }
    shape = dict(body, sig="A" * 86)
    _validate_dispatch_shape(shape)
    preimage = DISPATCH_DOMAIN + _canonical_or_error(body, DispatchError)
    body["sig"] = sign_ed25519(secret_key_bytes, preimage, DispatchError)
    return body


def verify_dispatch(
    envelope: Any,
    payload: Mapping[str, Any],
    *,
    now: int | float | None = None,
    clock_skew: int | float = 60,
    expected_target_device_id: str | None = None,
    expected_ws_id: str | None = None,
    expected_action: str | None = None,
    trusted_callers=None,
    seen_nonces=None,
) -> dict[str, Any]:
    """Validate one dispatch envelope and bind it to the supplied plaintext payload.

    When ``seen_nonces`` is a mutable set/list, the nonce is inserted only after
    all checks and signature verification pass. A pre-existing nonce fails closed.
    """
    out = _validate_dispatch_shape(envelope)
    if now is None:
        now = time.time()
    if not isinstance(now, (int, float)) or isinstance(now, bool) or not math.isfinite(now):
        raise _err("now", "must be finite numeric unix epoch seconds", DispatchError)
    if (not isinstance(clock_skew, (int, float)) or isinstance(clock_skew, bool)
            or not math.isfinite(clock_skew) or clock_skew < 0):
        raise _err("clock_skew", "must be a finite non-negative number", DispatchError)
    if now - clock_skew > out["exp"]:
        raise _err("$.exp", "dispatch envelope is expired", DispatchError)
    if out["issued_at"] > now + clock_skew:
        raise _err("$.issued_at", "dispatch envelope is not yet valid", DispatchError)
    if expected_target_device_id is not None and out["target_device_id"] != expected_target_device_id:
        raise _err("$.target_device_id", "target device mismatch", DispatchError)
    if expected_ws_id is not None and out["ws_id"] != expected_ws_id:
        raise _err("$.ws_id", "workspace id mismatch", DispatchError)
    if expected_action is not None and out["action"] != expected_action:
        raise _err("$.action", "action mismatch", DispatchError)
    if trusted_callers is not None and not _contains(trusted_callers, out["caller_did"], "trusted_callers", DispatchError):
        raise _err("$.caller_did", "caller is not trusted", DispatchError)
    if seen_nonces is not None and _contains(seen_nonces, out["nonce"], "seen_nonces", DispatchError):
        raise _err("$.nonce", "replay detected", DispatchError)
    if payload_digest(payload) != out["payload_sha256"]:
        raise _err("$.payload_sha256", "payload digest mismatch", DispatchError)
    preimage = DISPATCH_DOMAIN + _canonical_or_error(_unsigned(out), DispatchError)
    verify_ed25519_did(out["caller_did"], preimage, out["sig"], DispatchError)
    if seen_nonces is not None and hasattr(seen_nonces, "add"):
        seen_nonces.add(out["nonce"])
    elif seen_nonces is not None and hasattr(seen_nonces, "append"):
        seen_nonces.append(out["nonce"])
    return out
