"""Signed workspace control-frame contract profile ``ws-control-ed25519/1``.

Control frames (``ws:announce`` / ``ws:revoke``) are hub-visible routing
metadata, so unlike op envelopes they carry no payload secrecy: the
signature exists only to stop a hostile or compromised hub from forging
workspace membership statements. The contract:

* the signature covers the canonical JSON bytes of the payload with the
  ``auth`` key stripped, so attaching or stripping ``auth`` never changes
  the preimage;
* the ``auth`` object shape is ``{"profile", "signer", "sig"}`` where
  ``sig`` is the Ed25519 signature in unpadded base64url;
* verification is fail-closed: any missing or mismatched element yields
  ``(False, reason)`` rather than raising, so routers can drop the frame.
"""
from __future__ import annotations

from typing import Any, Callable, Mapping

from ._keys import b64url_decode, b64url_encode
from .canon import canonical_json_bytes
from .errors import WireError

CONTROL_SIG_PROFILE = "ws-control-ed25519/1"


def canonical_control_bytes(payload: Mapping[str, Any]) -> bytes:
    """Canonical JSON bytes of ``payload`` with the ``auth`` key stripped."""
    unsigned = {key: value for key, value in payload.items() if key != "auth"}
    return canonical_json_bytes(unsigned)


def build_control_auth(
    payload: Mapping[str, Any],
    *,
    signer_did: str,
    sign_fn: Callable[[bytes], bytes],
) -> dict[str, str]:
    """Return the ``auth`` object for a control frame.

    ``sign_fn`` receives the exact canonical preimage bytes and returns the
    raw 64-byte Ed25519 signature. Key custody stays with the caller.
    """
    sig = sign_fn(canonical_control_bytes(payload))
    return {
        "profile": CONTROL_SIG_PROFILE,
        "signer": signer_did,
        "sig": b64url_encode(bytes(sig)),
    }


def verify_control_auth(
    payload: Mapping[str, Any],
    *,
    expected_signer_did: str,
    verify_fn: Callable[[bytes, bytes], bool],
) -> tuple[bool, str]:
    """Fail-closed verification of a signed control frame.

    ``verify_fn(sig_bytes, preimage_bytes)`` must return True only for a
    valid signature under ``expected_signer_did``'s key. Returns
    ``(True, "ok")`` or ``(False, reason)``; never raises on bad input.
    """
    try:
        if not isinstance(payload, Mapping):
            return False, "payload is not an object"
        auth = payload.get("auth")
        if not isinstance(auth, dict):
            return False, "auth object missing"
        if auth.get("profile") != CONTROL_SIG_PROFILE:
            return False, "auth profile mismatch"
        signer = auth.get("signer")
        if not isinstance(signer, str) or not signer:
            return False, "auth signer missing"
        if signer != expected_signer_did:
            return False, "auth signer mismatch"
        sig_text = auth.get("sig")
        try:
            sig = b64url_decode(sig_text, WireError, "$.auth.sig", length=64)
        except WireError:
            return False, "auth sig is not a valid base64url signature"
        try:
            preimage = canonical_control_bytes(payload)
        except WireError as exc:
            return False, f"payload is not canonical JSON: {exc}"
        try:
            ok = bool(verify_fn(sig, preimage))
        except Exception:
            return False, "signature verification error"
        if not ok:
            return False, "signature invalid"
        return True, "ok"
    except Exception as exc:  # fail closed on anything unexpected
        return False, f"verification failure: {exc}"
