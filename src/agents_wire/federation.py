"""Cross-klanker federation wire contracts."""
from __future__ import annotations

import copy
import math
import os
import time
import uuid
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ._keys import b64url_decode, b64url_encode, did_from_secret, sign_ed25519, validate_did_key, verify_ed25519_did
from .canon import canonical_json_bytes, strict_json_loads
from .errors import FederationError, WireError

AGENT_CARD_SCHEMA = "a2a-card/1"
AGENT_CARD_DOMAIN = "agents-federation-card/1"
FEDERATION_GRANT_SCHEMA = "fed-grant-ed25519/1"
FEDERATION_GRANT_DOMAIN = "agents-federation-grant/1"
A2A_E2E_SCHEMA = "e2e-a2a/1"
A2A_E2E_DOMAIN = "agents-federation-e2e/1"


class FederationSchemaError(FederationError):
    """A federation object violates its exact wire schema."""


class FederationSignatureError(FederationError):
    """A federation Ed25519 signature or signer binding fails closed."""


class FederationExpiryError(FederationError):
    """A federation object is expired, not yet valid, or outside clock skew."""


class FederationScopeError(FederationError):
    """A federation grant does not carry the required scope."""


class FederationRecipientError(FederationError):
    """An encrypted federation envelope is not for the supplied recipient."""


class FederationCryptoError(FederationError):
    """A federation X25519/AES-GCM decryption operation fails closed."""


class _VerifiedMapping(dict):
    def __init__(self, data: Mapping[str, Any]):
        super().__init__(copy.deepcopy(dict(data)))

    def __getattr__(self, name: str) -> Any:
        try:
            return self[name]
        except KeyError as exc:
            raise AttributeError(name) from exc

    def as_dict(self) -> dict[str, Any]:
        return copy.deepcopy(dict(self))


class VerifiedAgentCard(_VerifiedMapping):
    """Validated and signature-verified ``a2a-card/1`` mapping."""

    @property
    def card(self) -> dict[str, Any]:
        return self.as_dict()


class VerifiedGrant(_VerifiedMapping):
    """Validated and signature-verified ``fed-grant-ed25519/1`` mapping."""

    @property
    def grant(self) -> dict[str, Any]:
        return self.as_dict()


_CARD_PAYLOAD_KEYS = {"kind", "did", "x25519_pub", "inbox_url", "public_personas", "issued_at", "expires_at"}
_CARD_KEYS = _CARD_PAYLOAD_KEYS | {"sig"}
_GRANT_PAYLOAD_KEYS = {
    "kind", "grant_id", "issuer_did", "subject_did", "scopes", "issued_at", "expires_at",
}
_GRANT_KEYS = _GRANT_PAYLOAD_KEYS | {"max_rpm", "sig"}
_E2E_PAYLOAD_REQUIRED = {"msg_id", "thread_id", "from_persona", "to_persona", "body", "sent_at"}
_E2E_PAYLOAD_KEYS = _E2E_PAYLOAD_REQUIRED | {"grant_id", "meta"}
_E2E_KEYS = {
    "kind", "msg_id", "sender_did", "recipient_did", "ephemeral_x25519_pub",
    "nonce", "ciphertext", "sent_at", "sig",
}


def _err(path: str, message: str, error_type=FederationSchemaError):
    return error_type(f"{path}: {message}")


def _object(value: Any, path: str, error_type=FederationSchemaError) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise _err(path, "must be a JSON object", error_type)
    return dict(value)


def _exact_keys(obj: Mapping[str, Any], allowed: set[str], required: set[str], path: str) -> None:
    missing = required - set(obj)
    if missing:
        raise _err(path, f"missing required key(s) {sorted(missing)}")
    unknown = set(obj) - allowed
    if unknown:
        raise _err(path, f"unknown key(s) {sorted(unknown)}")


def _nonempty_text(value: Any, path: str, error_type=FederationSchemaError) -> str:
    if not isinstance(value, str) or not value:
        raise _err(path, "must be non-empty text", error_type)
    return value


def _unix_ts(value: Any, path: str, error_type=FederationSchemaError) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise _err(path, "must be a non-negative integer unix timestamp", error_type)
    return value


def _positive_int(value: Any, path: str, error_type=FederationSchemaError) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise _err(path, "must be a positive integer", error_type)
    return value


def _canonical_or_error(obj: Mapping[str, Any], path: str = "$") -> bytes:
    try:
        return canonical_json_bytes(dict(obj))
    except WireError as exc:
        raise _err(path, f"value is not canonical JSON: {exc}") from exc


def _unsigned(obj: Mapping[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in obj.items() if key != "sig"}


def _preimage(domain: str, obj: Mapping[str, Any]) -> bytes:
    return f"{domain}\n".encode("utf-8") + _canonical_or_error(obj)


def _validate_now(now: Any) -> int | float:
    if now is None:
        return int(time.time())
    if not isinstance(now, (int, float)) or isinstance(now, bool) or not math.isfinite(now):
        raise _err("now", "must be finite numeric unix epoch seconds", FederationExpiryError)
    return now


def _validate_time_window(issued_at: int, expires_at: int, now: Any, *, object_name: str) -> None:
    now = _validate_now(now)
    if issued_at > now:
        raise _err("$.issued_at", f"{object_name} is not yet valid", FederationExpiryError)
    if now >= expires_at:
        raise _err("$.expires_at", f"{object_name} is expired", FederationExpiryError)


def _validate_url(value: Any, path: str) -> str:
    _nonempty_text(value, path)
    if value != value.strip() or any(ch.isspace() for ch in value):
        raise _err(path, "must not contain whitespace")
    try:
        parts = urlsplit(value)
    except ValueError as exc:
        raise _err(path, "must be an absolute http or https URL") from exc
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        raise _err(path, "must be an absolute http or https URL")
    return value


def _validate_public_personas(value: Any) -> list[Any]:
    if not isinstance(value, list):
        raise _err("$.public_personas", "must be a list of strings or objects")
    for index, item in enumerate(value):
        path = f"$.public_personas[{index}]"
        if isinstance(item, str):
            if not item:
                raise _err(path, "persona text must be non-empty")
        elif not isinstance(item, dict):
            raise _err(path, "must be a string or object")
    return copy.deepcopy(value)


def _x25519_public_bytes(value: Any, path: str) -> bytes:
    if isinstance(value, X25519PublicKey):
        raw = value.public_bytes(Encoding.Raw, PublicFormat.Raw)
    elif isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
    elif isinstance(value, str):
        raw = b64url_decode(value, FederationSchemaError, path, length=32)
    else:
        raise _err(path, "must be 32 raw bytes or unpadded base64url text")
    if len(raw) != 32:
        raise _err(path, "must be exactly 32 bytes")
    try:
        X25519PublicKey.from_public_bytes(raw)
    except ValueError as exc:
        raise _err(path, "invalid X25519 public key") from exc
    return raw


def _x25519_private_bytes(value: Any, path: str) -> bytes:
    if isinstance(value, X25519PrivateKey):
        raw = value.private_bytes_raw()
    elif isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
    elif isinstance(value, str):
        raw = b64url_decode(value, FederationSchemaError, path, length=32)
    else:
        raise _err(path, "must be 32 raw bytes or unpadded base64url text")
    if len(raw) != 32:
        raise _err(path, "must be exactly 32 bytes")
    try:
        X25519PrivateKey.from_private_bytes(raw)
    except ValueError as exc:
        raise _err(path, "invalid X25519 private key") from exc
    return raw


def _x25519_public_b64(value: Any, path: str) -> str:
    raw = _x25519_public_bytes(value, path)
    if isinstance(value, str):
        return value
    return b64url_encode(raw)


def _hkdf_key(shared: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=SHA256(), length=32, salt=None, info=info).derive(shared)


def _e2e_info(sender_did: str, recipient_did: str, msg_id: str) -> bytes:
    return f"lolaplex:e2e-a2a:v1:{sender_did}:{recipient_did}:{msg_id}".encode("utf-8")


def _exchange(private_bytes: bytes, public_bytes: bytes, path: str) -> bytes:
    try:
        private = X25519PrivateKey.from_private_bytes(private_bytes)
        shared = private.exchange(X25519PublicKey.from_public_bytes(public_bytes))
    except ValueError as exc:
        raise _err(path, "X25519 key agreement failed", FederationCryptoError) from exc
    if shared == b"\0" * 32:
        raise _err(path, "contributory X25519 shared secret is refused", FederationCryptoError)
    return shared


def _validate_agent_card_shape(card: Any, *, signed: bool = True) -> dict[str, Any]:
    obj = _object(card, "$")
    allowed = _CARD_KEYS if signed else _CARD_PAYLOAD_KEYS
    required = _CARD_KEYS if signed else _CARD_PAYLOAD_KEYS
    _exact_keys(obj, allowed, required, "$")
    if obj["kind"] != AGENT_CARD_SCHEMA:
        raise _err("$.kind", f"must be {AGENT_CARD_SCHEMA!r}")
    out = copy.deepcopy(obj)
    validate_did_key(out["did"], FederationSchemaError, "$.did")
    _x25519_public_bytes(out["x25519_pub"], "$.x25519_pub")
    _validate_url(out["inbox_url"], "$.inbox_url")
    out["public_personas"] = _validate_public_personas(out["public_personas"])
    issued_at = _unix_ts(out["issued_at"], "$.issued_at")
    expires_at = _unix_ts(out["expires_at"], "$.expires_at")
    if expires_at <= issued_at:
        raise _err("$.expires_at", "must be greater than issued_at")
    if signed:
        b64url_decode(out["sig"], FederationSignatureError, "$.sig", length=64)
    _canonical_or_error(out)
    return out


def build_agent_card(
    did: str,
    x25519_pub: bytes | str | X25519PublicKey,
    inbox_url: str,
    public_personas: list[Any] | None = None,
    *,
    issued_at: int | None = None,
    expires_at: int | None = None,
    ttl_seconds: int = 3600,
) -> dict[str, Any]:
    """Build one unsigned ``a2a-card/1`` payload."""
    if issued_at is None:
        issued_at = int(time.time())
    issued_at = _unix_ts(issued_at, "issued_at")
    if expires_at is None:
        ttl_seconds = _positive_int(ttl_seconds, "ttl_seconds")
        expires_at = issued_at + ttl_seconds
    card = {
        "kind": AGENT_CARD_SCHEMA,
        "did": did,
        "x25519_pub": _x25519_public_b64(x25519_pub, "x25519_pub"),
        "inbox_url": inbox_url,
        "public_personas": [] if public_personas is None else copy.deepcopy(public_personas),
        "issued_at": issued_at,
        "expires_at": expires_at,
    }
    return _validate_agent_card_shape(card, signed=False)


def sign_agent_card(card: Mapping[str, Any], ed25519_sk: bytes) -> dict[str, Any]:
    """Sign one unsigned agent card whose ``did`` matches the Ed25519 secret."""
    unsigned = _validate_agent_card_shape(card, signed=False)
    signer = did_from_secret(ed25519_sk, FederationSignatureError)
    if unsigned["did"] != signer:
        raise _err("$.did", "does not match signing secret", FederationSignatureError)
    sig = sign_ed25519(ed25519_sk, _preimage(AGENT_CARD_DOMAIN, unsigned), FederationSignatureError)
    return _validate_agent_card_shape(dict(unsigned, sig=sig))


def verify_agent_card(card: Any, *, now: int | float | None = None) -> VerifiedAgentCard:
    """Verify schema, signature, key shape, and exact validity window for one agent card."""
    out = _validate_agent_card_shape(card)
    preimage = _preimage(AGENT_CARD_DOMAIN, _unsigned(out))
    verify_ed25519_did(out["did"], preimage, out["sig"], FederationSignatureError, "$.sig")
    _validate_time_window(out["issued_at"], out["expires_at"], now, object_name="agent card")
    return VerifiedAgentCard(out)


def _validate_scopes(value: Any) -> list[str]:
    if not isinstance(value, list):
        raise _err("$.scopes", "must be a list of scope strings")
    out = []
    for index, scope in enumerate(value):
        out.append(_nonempty_text(scope, f"$.scopes[{index}]"))
    return out


def _validate_federation_grant_shape(grant: Any, *, signed: bool = True) -> dict[str, Any]:
    obj = _object(grant, "$")
    payload_required = set(_GRANT_PAYLOAD_KEYS)
    required = payload_required | {"sig"} if signed else payload_required
    allowed = _GRANT_KEYS if signed else _GRANT_KEYS - {"sig"}
    _exact_keys(obj, allowed, required, "$")
    if obj["kind"] != FEDERATION_GRANT_SCHEMA:
        raise _err("$.kind", f"must be {FEDERATION_GRANT_SCHEMA!r}")
    out = copy.deepcopy(obj)
    _nonempty_text(out["grant_id"], "$.grant_id")
    validate_did_key(out["issuer_did"], FederationSchemaError, "$.issuer_did")
    validate_did_key(out["subject_did"], FederationSchemaError, "$.subject_did")
    out["scopes"] = _validate_scopes(out["scopes"])
    if "max_rpm" in out:
        _positive_int(out["max_rpm"], "$.max_rpm")
    issued_at = _unix_ts(out["issued_at"], "$.issued_at")
    expires_at = _unix_ts(out["expires_at"], "$.expires_at")
    if expires_at <= issued_at:
        raise _err("$.expires_at", "must be greater than issued_at")
    if signed:
        b64url_decode(out["sig"], FederationSignatureError, "$.sig", length=64)
    return out


def sign_federation_grant(
    ed25519_sk: bytes,
    *,
    subject_did: str,
    scopes: list[str],
    issuer_did: str | None = None,
    grant_id: str | None = None,
    max_rpm: int | None = None,
    issued_at: int | None = None,
    expires_at: int | None = None,
    ttl_seconds: int = 3600,
) -> dict[str, Any]:
    """Mint and sign one ``fed-grant-ed25519/1`` grant."""
    signer = did_from_secret(ed25519_sk, FederationSignatureError)
    if issuer_did is not None and issuer_did != signer:
        raise _err("issuer_did", "does not match signing secret", FederationSignatureError)
    if issued_at is None:
        issued_at = int(time.time())
    issued_at = _unix_ts(issued_at, "issued_at")
    if expires_at is None:
        ttl_seconds = _positive_int(ttl_seconds, "ttl_seconds")
        expires_at = issued_at + ttl_seconds
    grant: dict[str, Any] = {
        "kind": FEDERATION_GRANT_SCHEMA,
        "grant_id": grant_id if grant_id is not None else uuid.uuid4().hex,
        "issuer_did": signer,
        "subject_did": subject_did,
        "scopes": copy.deepcopy(scopes),
        "issued_at": issued_at,
        "expires_at": expires_at,
    }
    if max_rpm is not None:
        grant["max_rpm"] = max_rpm
    unsigned = _validate_federation_grant_shape(grant, signed=False)
    sig = sign_ed25519(ed25519_sk, _preimage(FEDERATION_GRANT_DOMAIN, unsigned), FederationSignatureError)
    return _validate_federation_grant_shape(dict(unsigned, sig=sig))


def verify_federation_grant(
    grant: Any,
    *,
    expected_issuer: str | None = None,
    expected_subject: str | None = None,
    required_scope: str | None = None,
    now: int | float | None = None,
) -> VerifiedGrant:
    """Verify one federation grant's schema, signature, trust bindings, scope, and validity."""
    out = _validate_federation_grant_shape(grant)
    preimage = _preimage(FEDERATION_GRANT_DOMAIN, _unsigned(out))
    verify_ed25519_did(out["issuer_did"], preimage, out["sig"], FederationSignatureError, "$.sig")
    if expected_issuer is not None:
        validate_did_key(expected_issuer, FederationSchemaError, "expected_issuer")
        if out["issuer_did"] != expected_issuer:
            raise _err("$.issuer_did", "issuer DID mismatch", FederationSignatureError)
    if expected_subject is not None:
        validate_did_key(expected_subject, FederationSchemaError, "expected_subject")
        if out["subject_did"] != expected_subject:
            raise _err("$.subject_did", "subject DID mismatch", FederationSignatureError)
    if required_scope is not None:
        _nonempty_text(required_scope, "required_scope")
        if required_scope not in out["scopes"]:
            raise _err("$.scopes", f"missing required scope {required_scope!r}", FederationScopeError)
    _validate_time_window(out["issued_at"], out["expires_at"], now, object_name="federation grant")
    return VerifiedGrant(out)


def _validate_e2e_payload(payload: Any) -> dict[str, Any]:
    obj = _object(payload, "payload")
    _exact_keys(obj, _E2E_PAYLOAD_KEYS, _E2E_PAYLOAD_REQUIRED, "payload")
    out = copy.deepcopy(obj)
    for key in ("msg_id", "thread_id", "from_persona", "to_persona"):
        _nonempty_text(out[key], f"payload.{key}")
    if not isinstance(out["body"], str):
        raise _err("payload.body", "must be text")
    _unix_ts(out["sent_at"], "payload.sent_at")
    if "grant_id" in out:
        _nonempty_text(out["grant_id"], "payload.grant_id")
    if "meta" in out and not isinstance(out["meta"], dict):
        raise _err("payload.meta", "must be a JSON object")
    _canonical_or_error(out, "payload")
    return out


def _validate_e2e_shape(envelope: Any, *, signed: bool = True) -> dict[str, Any]:
    obj = _object(envelope, "$")
    required = set(_E2E_KEYS if signed else _E2E_KEYS - {"sig"})
    allowed = set(_E2E_KEYS if signed else _E2E_KEYS - {"sig"})
    _exact_keys(obj, allowed, required, "$")
    if obj["kind"] != A2A_E2E_SCHEMA:
        raise _err("$.kind", f"must be {A2A_E2E_SCHEMA!r}")
    out = copy.deepcopy(obj)
    _nonempty_text(out["msg_id"], "$.msg_id")
    validate_did_key(out["sender_did"], FederationSchemaError, "$.sender_did")
    validate_did_key(out["recipient_did"], FederationSchemaError, "$.recipient_did")
    _x25519_public_bytes(out["ephemeral_x25519_pub"], "$.ephemeral_x25519_pub")
    b64url_decode(out["nonce"], FederationSchemaError, "$.nonce", length=12)
    ciphertext = b64url_decode(out["ciphertext"], FederationSchemaError, "$.ciphertext")
    if len(ciphertext) < 16:
        raise _err("$.ciphertext", "is shorter than the GCM authentication tag")
    _unix_ts(out["sent_at"], "$.sent_at")
    if signed:
        b64url_decode(out["sig"], FederationSignatureError, "$.sig", length=64)
    return out


def seal_a2a_envelope(
    payload: Mapping[str, Any],
    *,
    sender_did: str,
    sender_ed25519_sk: bytes,
    recipient_did: str,
    recipient_x25519_pub: bytes | str | X25519PublicKey,
    sent_at: int | None = None,
) -> dict[str, Any]:
    """Encrypt-then-sign one message-scoped ``e2e-a2a/1`` envelope."""
    validate_did_key(sender_did, FederationSchemaError, "sender_did")
    validate_did_key(recipient_did, FederationSchemaError, "recipient_did")
    signer = did_from_secret(sender_ed25519_sk, FederationSignatureError)
    if signer != sender_did:
        raise _err("sender_did", "does not match sender_ed25519_sk", FederationSignatureError)
    recipient_public = _x25519_public_bytes(recipient_x25519_pub, "recipient_x25519_pub")
    if not isinstance(payload, Mapping):
        raise _err("payload", "must be a JSON object")
    plaintext_input = copy.deepcopy(dict(payload))
    if sent_at is None:
        sent_at = plaintext_input.get("sent_at", int(time.time()))
    sent_at = _unix_ts(sent_at, "sent_at")
    if "sent_at" in plaintext_input and plaintext_input["sent_at"] != sent_at:
        raise _err("payload.sent_at", "must match sent_at")
    plaintext_input["sent_at"] = sent_at
    plaintext_obj = _validate_e2e_payload(plaintext_input)
    plaintext = _canonical_or_error(plaintext_obj, "payload")

    ephemeral = X25519PrivateKey.generate()
    ephemeral_public = ephemeral.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    shared = _exchange(
        ephemeral.private_bytes_raw(),
        recipient_public,
        "recipient_x25519_pub",
    )
    info = _e2e_info(sender_did, recipient_did, plaintext_obj["msg_id"])
    key = _hkdf_key(shared, info)
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, info)
    envelope: dict[str, Any] = {
        "kind": A2A_E2E_SCHEMA,
        "msg_id": plaintext_obj["msg_id"],
        "sender_did": sender_did,
        "recipient_did": recipient_did,
        "ephemeral_x25519_pub": b64url_encode(ephemeral_public),
        "nonce": b64url_encode(nonce),
        "ciphertext": b64url_encode(ciphertext),
        "sent_at": sent_at,
    }
    unsigned = _validate_e2e_shape(envelope, signed=False)
    sig = sign_ed25519(sender_ed25519_sk, _preimage(A2A_E2E_DOMAIN, unsigned), FederationSignatureError)
    return _validate_e2e_shape(dict(unsigned, sig=sig))


def _validate_max_skew(max_skew_s: Any) -> int | float | None:
    if max_skew_s is None:
        return None
    if (not isinstance(max_skew_s, (int, float)) or isinstance(max_skew_s, bool)
            or not math.isfinite(max_skew_s) or max_skew_s < 0):
        raise _err("max_skew_s", "must be a finite non-negative number", FederationExpiryError)
    return max_skew_s


def open_a2a_envelope(
    envelope: Any,
    *,
    recipient_did: str,
    recipient_x25519_sk: bytes | str | X25519PrivateKey,
    expected_sender_did: str | None = None,
    max_skew_s: int | float | None = None,
) -> dict[str, Any]:
    """Verify then decrypt one ``e2e-a2a/1`` envelope fail-closed.

    When supplied, ``max_skew_s`` is the maximum absolute difference between
    local receive time and the signed ``sent_at`` timestamp.
    """
    out = _validate_e2e_shape(envelope)
    validate_did_key(recipient_did, FederationSchemaError, "recipient_did")
    if out["recipient_did"] != recipient_did:
        raise _err("$.recipient_did", "recipient DID mismatch", FederationRecipientError)
    if expected_sender_did is not None:
        validate_did_key(expected_sender_did, FederationSchemaError, "expected_sender_did")
        if out["sender_did"] != expected_sender_did:
            raise _err("$.sender_did", "sender DID mismatch", FederationSignatureError)
    max_skew_s = _validate_max_skew(max_skew_s)
    if max_skew_s is not None and abs(time.time() - out["sent_at"]) > max_skew_s:
        raise _err("$.sent_at", "message timestamp is outside the allowed clock skew", FederationExpiryError)

    preimage = _preimage(A2A_E2E_DOMAIN, _unsigned(out))
    verify_ed25519_did(out["sender_did"], preimage, out["sig"], FederationSignatureError, "$.sig")

    ephemeral_public = b64url_decode(out["ephemeral_x25519_pub"], FederationSchemaError, "$.ephemeral_x25519_pub", length=32)
    nonce = b64url_decode(out["nonce"], FederationSchemaError, "$.nonce", length=12)
    ciphertext = b64url_decode(out["ciphertext"], FederationSchemaError, "$.ciphertext")
    recipient_private = _x25519_private_bytes(recipient_x25519_sk, "recipient_x25519_sk")
    shared = _exchange(recipient_private, ephemeral_public, "$.ephemeral_x25519_pub")
    info = _e2e_info(out["sender_did"], out["recipient_did"], out["msg_id"])
    key = _hkdf_key(shared, info)
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, info)
    except InvalidTag as exc:
        raise _err("$.ciphertext", "ciphertext authentication failed", FederationCryptoError) from exc
    try:
        plaintext_obj = strict_json_loads(plaintext)
    except WireError as exc:
        raise _err("$.ciphertext", "decrypted plaintext is not strict canonical JSON", FederationCryptoError) from exc
    plaintext_obj = _validate_e2e_payload(plaintext_obj)
    if plaintext_obj["msg_id"] != out["msg_id"]:
        raise _err("$.ciphertext", "plaintext msg_id does not match the signed envelope header", FederationCryptoError)
    if plaintext_obj["sent_at"] != out["sent_at"]:
        raise _err("$.ciphertext", "plaintext sent_at does not match the signed envelope header", FederationCryptoError)
    return plaintext_obj
