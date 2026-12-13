"""Signed-envelope contract profile ``oplog-sig-ed25519/1``.

This package is stdlib-only and deliberately does not implement Ed25519
cryptography; that lives in ``agents-keys``. What lives here is the exact
wire contract a consuming signer/verifier must agree on byte-for-byte:

* the ``auth`` object shape (``{"v": 1, "signer": did:key:z…, "sig": …}``),
* the scope grammar (``ws:<id>`` / ``user:<id>``) the signature binds to,
* and the signing preimage: domain-separation line, scope line, then the
  canonical envelope bytes — which cover only the 7 core contract keys and
  therefore never the ``auth`` object itself. Attaching or stripping ``auth``
  never changes the preimage.
"""
from __future__ import annotations

import re
from typing import Any, Mapping

from .canon import canonical_envelope_bytes
from .envelope import validate_envelope
from .errors import EnvelopeError

SIG_PROFILE = "oplog-sig-ed25519/1"
SIG_DOMAIN = "agents-oplog-sig/1"
SIG_VERSION = 1
AUTH_KEYS = {"v", "signer", "sig"}

_SCOPE_RE = re.compile(r"^(ws|user):[A-Za-z0-9._-]{1,128}$")
_SIGNER_RE = re.compile(r"^did:key:z[1-9A-HJ-NP-Za-km-z]{32,128}$")
_SIG_RE = re.compile(r"^[A-Za-z0-9_-]{86}$")


def _err(path: str, message: str) -> EnvelopeError:
    return EnvelopeError(f"{path}: {message}")


def validate_scope(scope: object) -> str:
    """Validate a signature scope binding ``ws:<id>`` or ``user:<id>``."""
    if not isinstance(scope, str) or not _SCOPE_RE.match(scope):
        raise EnvelopeError(
            f"scope must match 'ws:<id>' or 'user:<id>' with id charset [A-Za-z0-9._-] len 1..128; got {scope!r}")
    return scope


def validate_auth(value: object, path: str = "$.auth") -> dict[str, Any]:
    """Validate a signature object and return ``{"v", "signer", "sig"}``.

    ``sig`` is exactly a 64-byte Ed25519 signature in unpadded base64url
    (86 chars, matching ``agents-keys``). Cryptographic verification is the
    consuming layer's job; this is the wire shape contract.
    """
    if not isinstance(value, dict):
        raise _err(path, "must be a JSON object")
    missing = AUTH_KEYS - set(value)
    if missing:
        raise _err(path, f"missing required key(s) {sorted(missing)}")
    unknown = set(value) - AUTH_KEYS
    if unknown:
        raise _err(path, f"unknown key(s) {sorted(unknown)}")
    v = value["v"]
    if not isinstance(v, int) or isinstance(v, bool) or v != SIG_VERSION:
        raise _err(f"{path}.v", f"must be exact int {SIG_VERSION}")
    signer = value["signer"]
    if not isinstance(signer, str) or not signer.startswith("did:key:z") or not _SIGNER_RE.match(signer):
        raise _err(f"{path}.signer", "must be a base58btc did:key of shape 'did:key:z<32..128 base58btc chars>'")
    sig = value["sig"]
    if not isinstance(sig, str) or not _SIG_RE.match(sig):
        raise _err(f"{path}.sig", "must be a 64-byte Ed25519 signature in unpadded base64url (86 chars)")
    return {"v": SIG_VERSION, "signer": signer, "sig": sig}


def signing_preimage(envelope: Mapping[str, Any], scope: str, *, strict_hlc: bool = False) -> bytes:
    """Exact bytes a signer signs and a verifier reconstructs.

    Layout: ``<SIG_DOMAIN>\n<scope>\n`` followed by the canonical envelope
    bytes. The canonical bytes cover exactly the 7 core contract keys, so a
    signed envelope and its unsigned twin share one preimage.
    """
    scope = validate_scope(scope)
    core = validate_envelope(envelope, strict_hlc=strict_hlc)
    payload_bytes = canonical_envelope_bytes(core)
    return f"{SIG_DOMAIN}\n{scope}\n".encode("utf-8") + payload_bytes


def attach_auth(envelope: Mapping[str, Any], *, signer: str, sig: str, strict_hlc: bool = False) -> dict[str, Any]:
    """Return a validated copy of ``envelope`` carrying a validated auth object."""
    core = validate_envelope(envelope, strict_hlc=strict_hlc)
    auth = validate_auth({"v": SIG_VERSION, "signer": signer, "sig": sig})
    return {**core, "auth": auth}
