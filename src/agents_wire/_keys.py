"""Internal Ed25519/did:key helpers shared by signed wire profiles."""
from __future__ import annotations

import base64
import binascii
import re
from typing import TypeVar

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .errors import WireError

ErrorT = TypeVar("ErrorT", bound=WireError)

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_INDEX = {ch: i for i, ch in enumerate(_B58_ALPHABET)}
_ED25519_MULTICODEC = b"\xed\x01"


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64url_decode(value: object, error_type: type[ErrorT], path: str, *, length: int | None = None) -> bytes:
    if (not isinstance(value, str) or not value or "=" in value
            or re.fullmatch(r"[A-Za-z0-9_-]+", value) is None):
        raise error_type(f"{path}: must be unpadded base64url text")
    try:
        out = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (binascii.Error, ValueError) as exc:
        raise error_type(f"{path}: must be unpadded base64url text") from exc
    if length is not None and len(out) != length:
        raise error_type(f"{path}: must decode to exactly {length} bytes")
    if b64url_encode(out) != value:
        raise error_type(f"{path}: must be canonical unpadded base64url text")
    return out


def _b58encode(data: bytes) -> str:
    zeros = len(data) - len(data.lstrip(b"\0"))
    number = int.from_bytes(data, "big")
    chars = []
    while number:
        number, rem = divmod(number, 58)
        chars.append(_B58_ALPHABET[rem])
    return "1" * zeros + "".join(reversed(chars or []))


def _b58decode(text: str, error_type: type[ErrorT], path: str) -> bytes:
    if not text:
        raise error_type(f"{path}: empty base58btc payload")
    number = 0
    try:
        for ch in text:
            number = number * 58 + _B58_INDEX[ch]
    except KeyError as exc:
        raise error_type(f"{path}: invalid base58btc character") from exc
    zeros = len(text) - len(text.lstrip("1"))
    body = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    return b"\0" * zeros + body


def did_from_ed25519_public(public_key: bytes) -> str:
    if len(public_key) != 32:
        raise WireError("ed25519 public key must be exactly 32 bytes")
    return "did:key:z" + _b58encode(_ED25519_MULTICODEC + public_key)


def ed25519_public_from_did(did: object, error_type: type[ErrorT], path: str) -> bytes:
    if not isinstance(did, str) or not did.startswith("did:key:z"):
        raise error_type(f"{path}: must be a did:key:z Ed25519 DID")
    raw = _b58decode(did[len("did:key:z"):], error_type, path)
    if len(raw) != 34 or not raw.startswith(_ED25519_MULTICODEC):
        raise error_type(f"{path}: must encode multicodec ed25519-pub plus 32 public bytes")
    return raw[2:]


def validate_did_key(did: object, error_type: type[ErrorT], path: str) -> str:
    ed25519_public_from_did(did, error_type, path)
    return did  # type: ignore[return-value]


def normalize_ed25519_secret(secret_key_bytes: bytes, error_type: type[ErrorT] = WireError) -> bytes:
    """Return the 32-byte seed from a raw seed or libsodium 64-byte secret."""
    if not isinstance(secret_key_bytes, (bytes, bytearray)):
        raise error_type("secret key must be bytes")
    raw = bytes(secret_key_bytes)
    if len(raw) == 32:
        return raw
    if len(raw) == 64:
        seed, embedded_public = raw[:32], raw[32:]
        public = ed25519_public_from_seed(seed)
        if embedded_public != public:
            raise error_type("64-byte secret key public half does not match its seed")
        return seed
    raise error_type("secret key must be a 32-byte seed or 64-byte libsodium secret")


def ed25519_private_from_seed(seed: bytes) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(seed)


def ed25519_public_from_seed(seed: bytes) -> bytes:
    private = ed25519_private_from_seed(seed)
    return private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def did_from_secret(secret_key_bytes: bytes, error_type: type[ErrorT] = WireError) -> str:
    seed = normalize_ed25519_secret(secret_key_bytes, error_type)
    return did_from_ed25519_public(ed25519_public_from_seed(seed))


def sign_ed25519(secret_key_bytes: bytes, message: bytes, error_type: type[ErrorT] = WireError) -> str:
    seed = normalize_ed25519_secret(secret_key_bytes, error_type)
    sig = ed25519_private_from_seed(seed).sign(message)
    return b64url_encode(sig)


def verify_ed25519_did(did: str, message: bytes, sig: object, error_type: type[ErrorT], path: str = "$.sig") -> None:
    public_bytes = ed25519_public_from_did(did, error_type, "$.signer")
    sig_bytes = b64url_decode(sig, error_type, path, length=64)
    try:
        Ed25519PublicKey.from_public_bytes(public_bytes).verify(sig_bytes, message)
    except InvalidSignature as exc:
        raise error_type(f"{path}: invalid Ed25519 signature") from exc
    except ValueError as exc:
        raise error_type(f"{path}: invalid Ed25519 public key") from exc
