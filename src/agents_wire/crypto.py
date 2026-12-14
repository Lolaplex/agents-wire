"""End-to-end op-log encryption and Ed25519/X25519 key conversion."""
from __future__ import annotations

import hashlib
import os
from typing import Any, Mapping

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ._keys import (
    b64url_decode,
    b64url_encode,
    did_from_secret,
    ed25519_public_from_did,
    normalize_ed25519_secret,
    validate_did_key,
)
from .canon import canonical_json_bytes, strict_json_loads
from .errors import CryptoError, WireError

KEYWRAP_SCHEMA = "e2e-keywrap/1"
OP_E2E_SCHEMA = "e2e-op/1"

_P = 2**255 - 19
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)
_IDENTITY = (0, 1)

_KEYWRAP_KEYS = {"schema", "plane_id", "key_gen", "recipient_did", "epk", "nonce", "ct"}
_OP_KEYS = {"schema", "plane_id", "key_gen", "nonce", "ct"}


def _err(path: str, message: str) -> CryptoError:
    return CryptoError(f"{path}: {message}")


def _edwards_add(p1: tuple[int, int], p2: tuple[int, int]) -> tuple[int, int]:
    x1, y1 = p1
    x2, y2 = p2
    xyxy = _D * x1 * x2 * y1 * y2 % _P
    x3 = (x1 * y2 + x2 * y1) * pow((1 + xyxy) % _P, _P - 2, _P) % _P
    y3 = (y1 * y2 + x1 * x2) * pow((1 - xyxy) % _P, _P - 2, _P) % _P
    return x3, y3


def _edwards_mul(point: tuple[int, int], scalar: int) -> tuple[int, int]:
    out = _IDENTITY
    addend = point
    while scalar:
        if scalar & 1:
            out = _edwards_add(out, addend)
        addend = _edwards_add(addend, addend)
        scalar >>= 1
    return out


def _recover_edwards_x(y: int, sign: int) -> int | None:
    yy = y * y % _P
    numerator = (yy - 1) % _P
    denominator = (_D * yy + 1) % _P
    if denominator == 0:
        return None
    x2 = numerator * pow(denominator, _P - 2, _P) % _P
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P:
        return None
    if x == 0 and sign:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


def _decode_edwards_point(ed_pub_32: bytes) -> tuple[int, int]:
    sign = ed_pub_32[31] >> 7
    y = int.from_bytes(ed_pub_32, "little") & ((1 << 255) - 1)
    if y >= _P:
        raise _err("ed25519 public key", "non-canonical field encoding")
    x = _recover_edwards_x(y, sign)
    if x is None:
        raise _err("ed25519 public key", "does not encode a valid curve point")
    return x, y


def ed25519_pub_to_x25519(ed_pub_32: bytes) -> bytes:
    """Convert an Ed25519 public key to Montgomery X25519 form (RFC 7748).

    The top bit of the Edwards encoding is the x sign bit and is cleared before
    interpreting y. Identity, invalid, non-canonical, and low-order points fail
    closed instead of producing contributory shared-secret material.
    """
    if not isinstance(ed_pub_32, (bytes, bytearray)) or len(bytes(ed_pub_32)) != 32:
        raise _err("ed25519 public key", "must be exactly 32 bytes")
    raw = bytes(ed_pub_32)
    x, y = _decode_edwards_point(raw)
    if _edwards_mul((x, y), 8) == _IDENTITY:
        raise _err("ed25519 public key", "identity or low-order point is refused")
    denominator = (1 - y) % _P
    if denominator == 0:
        raise _err("ed25519 public key", "identity point is refused")
    u = (1 + y) * pow(denominator, _P - 2, _P) % _P
    return u.to_bytes(32, "little")


def ed25519_seed_to_x25519(ed_seed_32: bytes) -> bytes:
    """Convert a 32-byte Ed25519 seed to the clamped X25519 private scalar."""
    if not isinstance(ed_seed_32, (bytes, bytearray)) or len(bytes(ed_seed_32)) != 32:
        raise _err("ed25519 seed", "must be exactly 32 bytes")
    scalar = bytearray(hashlib.sha512(bytes(ed_seed_32)).digest()[:32])
    scalar[0] &= 248
    scalar[31] &= 127
    scalar[31] |= 64
    return bytes(scalar)


def _positive_int(value: Any, path: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise _err(path, "must be a positive integer")
    return value


def _nonnegative_int(value: Any, path: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise _err(path, "must be a non-negative integer")
    return value


def _nonempty_text(value: Any, path: str) -> str:
    if not isinstance(value, str) or not value:
        raise _err(path, "must be non-empty text")
    return value


def _plane_key(value: bytes) -> bytes:
    if not isinstance(value, (bytes, bytearray)) or len(bytes(value)) != 32:
        raise _err("plane key", "must be exactly 32 bytes")
    return bytes(value)


def _x25519_public_key(public_bytes: bytes, path: str) -> X25519PublicKey:
    try:
        return X25519PublicKey.from_public_bytes(public_bytes)
    except ValueError as exc:
        raise _err(path, "invalid X25519 public key") from exc


def _exchange(private_bytes: bytes, public_bytes: bytes, path: str) -> bytes:
    try:
        private = X25519PrivateKey.from_private_bytes(private_bytes)
        shared = private.exchange(_x25519_public_key(public_bytes, path))
    except ValueError as exc:
        raise _err(path, "X25519 key agreement failed") from exc
    if shared == b"\0" * 32:
        raise _err(path, "contributory X25519 shared secret is refused")
    return shared


def _wrap_info(plane_id: str, key_gen: int, recipient_did: str) -> bytes:
    return f"lolaplex:e2e-wrap:v1:{plane_id}:{key_gen}:{recipient_did}".encode("utf-8")


def _op_info(plane_id: str, op_ord: int, signer_did: str, key_gen: int) -> bytes:
    return f"lolaplex:e2e-op:v1:{plane_id}:{op_ord}:{signer_did}:{key_gen}".encode("utf-8")


def _hkdf_kek(shared: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=SHA256(), length=32, salt=None, info=info).derive(shared)


def generate_plane_key() -> bytes:
    """Generate one fresh 256-bit plane group key."""
    return os.urandom(32)


def wrap_plane_key(plane_key_32: bytes, recipient_did: str, *, plane_id: str, key_gen: int = 1) -> dict[str, Any]:
    """Wrap a plane key to one recipient DID using ephemeral X25519 + AES-GCM."""
    plane_key = _plane_key(plane_key_32)
    _nonempty_text(plane_id, "plane_id")
    _positive_int(key_gen, "key_gen")
    validate_did_key(recipient_did, CryptoError, "recipient_did")
    recipient_ed_pub = ed25519_public_from_did(recipient_did, CryptoError, "recipient_did")
    recipient_x_pub = ed25519_pub_to_x25519(recipient_ed_pub)

    ephemeral = X25519PrivateKey.generate()
    ephemeral_public = ephemeral.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    shared = ephemeral.exchange(X25519PublicKey.from_public_bytes(recipient_x_pub))
    if shared == b"\0" * 32:
        raise _err("recipient_did", "contributory X25519 shared secret is refused")
    info = _wrap_info(plane_id, key_gen, recipient_did)
    kek = _hkdf_kek(shared, info)
    nonce = os.urandom(12)
    ct = AESGCM(kek).encrypt(nonce, plane_key, info)
    return {
        "schema": KEYWRAP_SCHEMA,
        "plane_id": plane_id,
        "key_gen": key_gen,
        "recipient_did": recipient_did,
        "epk": b64url_encode(ephemeral_public),
        "nonce": b64url_encode(nonce),
        "ct": b64url_encode(ct),
    }


def _validate_wrapped(wrapped: Any) -> dict[str, Any]:
    if not isinstance(wrapped, dict):
        raise _err("$", "must be a JSON object")
    missing = _KEYWRAP_KEYS - set(wrapped)
    if missing:
        raise _err("$", f"missing required key(s) {sorted(missing)}")
    unknown = set(wrapped) - _KEYWRAP_KEYS
    if unknown:
        raise _err("$", f"unknown key(s) {sorted(unknown)}")
    out = dict(wrapped)
    if out["schema"] != KEYWRAP_SCHEMA:
        raise _err("$.schema", f"must be {KEYWRAP_SCHEMA!r}")
    _nonempty_text(out["plane_id"], "$.plane_id")
    _positive_int(out["key_gen"], "$.key_gen")
    validate_did_key(out["recipient_did"], CryptoError, "$.recipient_did")
    return out


def unwrap_plane_key(
    wrapped: Mapping[str, Any],
    recipient_ed25519_seed_or_secret: bytes,
    *,
    expected_plane_id: str | None = None,
) -> bytes:
    """Unwrap a plane key fail-closed for the matching recipient DID."""
    out = _validate_wrapped(wrapped)
    if expected_plane_id is not None and out["plane_id"] != expected_plane_id:
        raise _err("$.plane_id", "plane id mismatch")
    seed = normalize_ed25519_secret(recipient_ed25519_seed_or_secret, CryptoError)
    actual_did = did_from_secret(seed, CryptoError)
    if out["recipient_did"] != actual_did:
        raise _err("$.recipient_did", "recipient DID does not match the supplied secret key")
    epk = b64url_decode(out["epk"], CryptoError, "$.epk", length=32)
    nonce = b64url_decode(out["nonce"], CryptoError, "$.nonce", length=12)
    ct = b64url_decode(out["ct"], CryptoError, "$.ct")
    if len(ct) != 48:
        raise _err("$.ct", "wrapped plane-key ciphertext must be exactly 48 bytes")
    recipient_ed_pub = ed25519_public_from_did(actual_did, CryptoError, "$.recipient_did")
    recipient_x_private = ed25519_seed_to_x25519(seed)
    # The conversion of the public half is deliberate validation: malformed or
    # low-order recipient identity keys are unusable even if a ciphertext exists.
    ed25519_pub_to_x25519(recipient_ed_pub)
    shared = _exchange(recipient_x_private, epk, "$.epk")
    info = _wrap_info(out["plane_id"], out["key_gen"], out["recipient_did"])
    kek = _hkdf_kek(shared, info)
    try:
        plane_key = AESGCM(kek).decrypt(nonce, ct, info)
    except InvalidTag as exc:
        raise _err("$.ct", "ciphertext authentication failed") from exc
    if len(plane_key) != 32:
        raise _err("$.ct", "decrypted plane key has invalid length")
    return plane_key


def encrypt_op_payload(
    plane_key_32: bytes,
    payload: Mapping[str, Any],
    *,
    plane_id: str,
    op_ord: int,
    signer_did: str,
    key_gen: int = 1,
) -> dict[str, Any]:
    """Encrypt canonical op payload JSON under the plane group key."""
    plane_key = _plane_key(plane_key_32)
    if not isinstance(payload, Mapping):
        raise _err("payload", "must be a JSON object")
    _nonempty_text(plane_id, "plane_id")
    _nonnegative_int(op_ord, "op_ord")
    validate_did_key(signer_did, CryptoError, "signer_did")
    _positive_int(key_gen, "key_gen")
    try:
        plaintext = canonical_json_bytes(dict(payload))
    except WireError as exc:
        raise _err("payload", f"payload is not canonical JSON: {exc}") from exc
    aad = _op_info(plane_id, op_ord, signer_did, key_gen)
    nonce = os.urandom(12)
    ct = AESGCM(plane_key).encrypt(nonce, plaintext, aad)
    return {
        "schema": OP_E2E_SCHEMA,
        "plane_id": plane_id,
        "key_gen": key_gen,
        "nonce": b64url_encode(nonce),
        "ct": b64url_encode(ct),
    }


def _validate_sealed(sealed: Any) -> dict[str, Any]:
    if not isinstance(sealed, dict):
        raise _err("$", "must be a JSON object")
    missing = _OP_KEYS - set(sealed)
    if missing:
        raise _err("$", f"missing required key(s) {sorted(missing)}")
    unknown = set(sealed) - _OP_KEYS
    if unknown:
        raise _err("$", f"unknown key(s) {sorted(unknown)}")
    out = dict(sealed)
    if out["schema"] != OP_E2E_SCHEMA:
        raise _err("$.schema", f"must be {OP_E2E_SCHEMA!r}")
    _nonempty_text(out["plane_id"], "$.plane_id")
    _positive_int(out["key_gen"], "$.key_gen")
    return out


def decrypt_op_payload(
    plane_key_32: bytes,
    sealed: Mapping[str, Any],
    *,
    expected_plane_id: str,
    expected_ord: int,
    expected_signer_did: str,
) -> dict[str, Any]:
    """Decrypt an op payload while binding plane, ordinal, signer, and key generation."""
    plane_key = _plane_key(plane_key_32)
    out = _validate_sealed(sealed)
    if out["plane_id"] != expected_plane_id:
        raise _err("$.plane_id", "plane id mismatch")
    _nonnegative_int(expected_ord, "expected_ord")
    validate_did_key(expected_signer_did, CryptoError, "expected_signer_did")
    nonce = b64url_decode(out["nonce"], CryptoError, "$.nonce", length=12)
    ct = b64url_decode(out["ct"], CryptoError, "$.ct")
    if len(ct) < 16:
        raise _err("$.ct", "ciphertext is shorter than the GCM authentication tag")
    aad = _op_info(expected_plane_id, expected_ord, expected_signer_did, out["key_gen"])
    try:
        plaintext = AESGCM(plane_key).decrypt(nonce, ct, aad)
    except InvalidTag as exc:
        raise _err("$.ct", "ciphertext authentication failed") from exc
    try:
        value = strict_json_loads(plaintext)
    except WireError as exc:
        raise _err("$.ct", "decrypted plaintext is not strict canonical JSON") from exc
    if not isinstance(value, dict):
        raise _err("$.ct", "decrypted plaintext must be a JSON object")
    return value
