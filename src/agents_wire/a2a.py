"""Canonical signed inter-persona and inter-klanker wire contracts."""
from __future__ import annotations

import hashlib
import math
import time
import uuid
from typing import Any, Mapping

from ._keys import b64url_decode, did_from_secret, sign_ed25519, validate_did_key, verify_ed25519_did
from .canon import canonical_json_bytes
from .errors import WireError

A2A_MSG_PROFILE = "a2a-msg-ed25519/1"
A2A_MSG_DOMAIN = "agents-a2a-msg/1"
A2A_CLAIM_PROFILE = "a2a-claim-ed25519/1"
A2A_CLAIM_DOMAIN = "agents-a2a-claim/1"
A2A_MAX_HOPS_CEILING = 8
A2A_DEFAULT_MAX_HOPS = 4
A2A_MAX_PAYLOAD_BYTES = 65536
A2A_MAX_LEASE_SEC = 600
A2A_KINDS = frozenset({"request", "reply", "ack", "nack", "cancel", "dlq"})


class A2AWireError(WireError):
    """An inter-persona/inter-klanker wire object violates its contract."""


class A2ASignatureError(A2AWireError):
    """A2A authentication, signer trust, or Ed25519 verification failed."""


class A2ALoopGuardError(A2AWireError):
    """A2A lineage, hop, fanout, or message budget guard failed."""


class A2APayloadLimitError(A2AWireError):
    """A2A canonical payload bytes exceed the wire size ceiling."""


class A2AExpiryError(A2AWireError):
    """A2A object is expired or not yet valid."""


_MSG_KEYS = {
    "v", "message_id", "conversation_id", "root_task_id", "parent_message_id", "kind",
    "from", "to", "lineage", "hop_count", "max_hops", "budget", "idempotency_key",
    "issued_at", "expires_at", "nonce", "payload_sha256", "payload", "auth",
}
_ENDPOINT_KEYS = {"did", "host_id", "ws_id", "persona"}
_BUDGET_KEYS = {"max_messages", "max_fanout"}
_AUTH_KEYS = {"v", "signer", "sig"}
_PAYLOAD_REQUIRED = {"subject", "text"}
_PAYLOAD_ALLOWED = {"subject", "text", "parts", "metadata"}
_CLAIM_KEYS = {
    "v", "claim_id", "message_id", "ws_id", "persona", "claimer_device_id", "claimer_did",
    "fence_token", "lease_sec", "issued_at", "expires_at", "nonce", "auth",
}
_RESPONSE_KINDS = {"reply", "ack", "nack", "cancel", "dlq"}
_MSG_PREIMAGE_PREFIX = f"{A2A_MSG_DOMAIN}\n".encode("utf-8")
_CLAIM_PREIMAGE_PREFIX = f"{A2A_CLAIM_DOMAIN}\n".encode("utf-8")


def _err(path: str, message: str, error_type=A2AWireError):
    return error_type(f"{path}: {message}")


def _object(value: Any, path: str, error_type=A2AWireError) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise _err(path, "must be a JSON object", error_type)
    return value


def _mapping_copy(value: Any, path: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise _err(path, "must be a JSON object")
    return dict(value)


def _exact_keys(obj: Mapping[str, Any], allowed: set[str], required: set[str], path: str, error_type=A2AWireError) -> None:
    missing = required - set(obj)
    if missing:
        raise _err(path, f"missing required key(s) {sorted(missing)}", error_type)
    unknown = set(obj) - allowed
    if unknown:
        raise _err(path, f"unknown key(s) {sorted(unknown)}", error_type)


def _nonempty_text(value: Any, path: str, error_type=A2AWireError) -> str:
    if not isinstance(value, str) or not value:
        raise _err(path, "must be non-empty text", error_type)
    return value


def _int_at_least(value: Any, path: str, minimum: int, error_type=A2AWireError) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
        raise _err(path, f"must be an integer >= {minimum}", error_type)
    return value


def _int_in_range(value: Any, path: str, minimum: int, maximum: int, error_type=A2AWireError) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not minimum <= value <= maximum:
        raise _err(path, f"must be an integer in [{minimum}, {maximum}]", error_type)
    return value


def _epoch_seconds(value: Any, path: str, error_type=A2AWireError) -> int | float:
    if not isinstance(value, (int, float)) or isinstance(value, bool) or not math.isfinite(value):
        raise _err(path, "must be finite numeric unix epoch seconds", error_type)
    return value


def _canonical_or_error(obj: Mapping[str, Any], path: str = "$") -> bytes:
    try:
        return canonical_json_bytes(dict(obj))
    except WireError as exc:
        raise _err(path, f"value is not canonical JSON: {exc}") from exc


def _contains(container: Any, value: str, path: str) -> bool:
    if isinstance(container, str):
        return container == value
    try:
        return value in container
    except TypeError as exc:
        raise _err(path, "must be a collection of exact signer strings", A2ASignatureError) from exc


def _validate_time_controls(now: Any, skew_sec: Any, error_type=A2AExpiryError) -> tuple[int | float, int | float]:
    if now is None:
        now = time.time()
    now = _epoch_seconds(now, "now", error_type)
    if (not isinstance(skew_sec, (int, float)) or isinstance(skew_sec, bool)
            or not math.isfinite(skew_sec) or skew_sec < 0):
        raise _err("skew_sec", "must be a finite non-negative number", error_type)
    return now, skew_sec


def _validate_auth(value: Any, profile: str, path: str = "$.auth") -> dict[str, Any]:
    obj = _object(value, path, A2ASignatureError)
    _exact_keys(obj, _AUTH_KEYS, _AUTH_KEYS, path, A2ASignatureError)
    if obj["v"] != profile:
        raise _err(f"{path}.v", f"must be {profile!r}", A2ASignatureError)
    validate_did_key(obj["signer"], A2ASignatureError, f"{path}.signer")
    b64url_decode(obj["sig"], A2ASignatureError, f"{path}.sig", length=64)
    return dict(obj)


def _validate_endpoint(value: Any, path: str, *, sender: bool) -> dict[str, Any]:
    obj = _object(value, path)
    _exact_keys(obj, _ENDPOINT_KEYS, _ENDPOINT_KEYS, path)
    out = dict(obj)
    if sender:
        validate_did_key(out["did"], A2AWireError, f"{path}.did")
        _nonempty_text(out["host_id"], f"{path}.host_id")
    else:
        if out["did"] is not None:
            _nonempty_text(out["did"], f"{path}.did")
        if out["host_id"] is not None:
            _nonempty_text(out["host_id"], f"{path}.host_id")
    _nonempty_text(out["ws_id"], f"{path}.ws_id")
    _nonempty_text(out["persona"], f"{path}.persona")
    return out


def _hop(persona: str, ws_id: str) -> str:
    return f"{persona}@{ws_id}"


def _validate_hop(value: Any, path: str) -> str:
    _nonempty_text(value, path)
    parts = value.split("@")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise _err(path, "must have exact shape '<persona>@<ws_id>'")
    return value


def _validate_lineage(value: Any, sender_hop: str) -> list[str]:
    if not isinstance(value, list) or not value:
        raise _err("$.lineage", "must be a non-empty list of hop strings")
    out = [_validate_hop(hop, f"$.lineage[{index}]") for index, hop in enumerate(value)]
    if out[-1] != sender_hop:
        raise _err("$.lineage", "must end with the sender '<persona>@<ws_id>' hop", A2ALoopGuardError)
    return out


def _validate_budget(value: Any) -> dict[str, Any]:
    obj = _object(value, "$.budget")
    _exact_keys(obj, _BUDGET_KEYS, _BUDGET_KEYS, "$.budget")
    out = dict(obj)
    _int_at_least(out["max_messages"], "$.budget.max_messages", 1)
    _int_at_least(out["max_fanout"], "$.budget.max_fanout", 1)
    return out


def _validate_payload(value: Any) -> tuple[dict[str, Any], bytes]:
    obj = _object(value, "$.payload")
    _exact_keys(obj, _PAYLOAD_ALLOWED, _PAYLOAD_REQUIRED, "$.payload")
    out = dict(obj)
    _nonempty_text(out["subject"], "$.payload.subject")
    if not isinstance(out["text"], str):
        raise _err("$.payload.text", "must be text")
    if "parts" in out and not isinstance(out["parts"], list):
        raise _err("$.payload.parts", "must be a JSON array")
    if "metadata" in out and not isinstance(out["metadata"], dict):
        raise _err("$.payload.metadata", "must be a JSON object")
    canonical = _canonical_or_error(out, "$.payload")
    if len(canonical) > A2A_MAX_PAYLOAD_BYTES:
        raise _err(
            "$.payload",
            f"canonical payload is {len(canonical)} bytes; ceiling is {A2A_MAX_PAYLOAD_BYTES}",
            A2APayloadLimitError,
        )
    return out, canonical


def _digest_hex(text: Any, path: str) -> str:
    if not isinstance(text, str) or len(text) != 64 or any(ch not in "0123456789abcdef" for ch in text):
        raise _err(path, "must be lowercase 64-hex SHA-256 text")
    return text


def _validate_message_shape(envelope: Any) -> dict[str, Any]:
    obj = _object(envelope, "$")
    _exact_keys(obj, _MSG_KEYS, _MSG_KEYS, "$")
    if obj["v"] != A2A_MSG_PROFILE:
        raise _err("$.v", f"must be {A2A_MSG_PROFILE!r}")
    out = dict(obj)
    for key in ("message_id", "conversation_id", "root_task_id", "idempotency_key"):
        _nonempty_text(out[key], f"$.{key}")
    if out["parent_message_id"] is not None:
        _nonempty_text(out["parent_message_id"], "$.parent_message_id")
    if not isinstance(out["kind"], str) or out["kind"] not in A2A_KINDS:
        raise _err("$.kind", f"must be one of {sorted(A2A_KINDS)}")
    sender = _validate_endpoint(out["from"], "$.from", sender=True)
    target = _validate_endpoint(out["to"], "$.to", sender=False)
    sender_hop = _hop(sender["persona"], sender["ws_id"])
    _validate_lineage(out["lineage"], sender_hop)
    hop_count = _int_at_least(out["hop_count"], "$.hop_count", 0, A2ALoopGuardError)
    max_hops = _int_in_range(
        out["max_hops"], "$.max_hops", 0, A2A_MAX_HOPS_CEILING, A2ALoopGuardError)
    if hop_count > max_hops:
        raise _err("$.hop_count", "must be less than or equal to max_hops", A2ALoopGuardError)
    if out["kind"] == "request":
        target_hop = _hop(target["persona"], target["ws_id"])
        if target_hop in out["lineage"]:
            raise _err("$.to", "request target would close a lineage cycle", A2ALoopGuardError)
    _validate_budget(out["budget"])
    issued_at = _epoch_seconds(out["issued_at"], "$.issued_at")
    expires_at = _epoch_seconds(out["expires_at"], "$.expires_at")
    if expires_at <= issued_at:
        raise _err("$.expires_at", "must be greater than issued_at")
    if not isinstance(out["nonce"], str) or len(out["nonce"]) < 16:
        raise _err("$.nonce", "must be text with length >= 16")
    payload, canonical_payload = _validate_payload(out["payload"])
    _digest_hex(out["payload_sha256"], "$.payload_sha256")
    if hashlib.sha256(canonical_payload).hexdigest() != out["payload_sha256"]:
        raise _err("$.payload_sha256", "payload digest mismatch")
    _validate_auth(out["auth"], A2A_MSG_PROFILE)
    if payload is not out["payload"]:
        out["payload"] = payload
    return out


def _unsigned(obj: Mapping[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in obj.items() if key != "auth"}


def _message_preimage(envelope: Mapping[str, Any]) -> bytes:
    return _MSG_PREIMAGE_PREFIX + _canonical_or_error(_unsigned(envelope))


def _verify_signature(signer: str, preimage: bytes, sig: str, verify_fn=None) -> None:
    if verify_fn is None:
        verify_ed25519_did(signer, preimage, sig, A2ASignatureError, "$.auth.sig")
        return
    try:
        result = verify_fn(signer, preimage, sig)
    except A2ASignatureError:
        raise
    except Exception as exc:
        raise A2ASignatureError(f"$.auth.sig: signature verifier failed closed: {exc}") from exc
    if result is not None and not result:
        raise A2ASignatureError("$.auth.sig: invalid Ed25519 signature")


def _check_message_auth_binding(envelope: Mapping[str, Any], trusted_signers=None) -> None:
    auth = envelope["auth"]
    if auth["signer"] != envelope["from"]["did"]:
        raise _err("$.auth.signer", "must exactly match $.from.did", A2ASignatureError)
    if trusted_signers is not None and not _contains(trusted_signers, auth["signer"], "trusted_signers"):
        raise _err("$.auth.signer", "signer is not trusted", A2ASignatureError)


def _check_message_time(envelope: Mapping[str, Any], now: Any, skew_sec: Any) -> None:
    now, skew_sec = _validate_time_controls(now, skew_sec)
    if envelope["issued_at"] > now + skew_sec:
        raise _err("$.issued_at", "message is not yet valid", A2AExpiryError)
    if now > envelope["expires_at"] + skew_sec:
        raise _err("$.expires_at", "message is expired", A2AExpiryError)


def sign_a2a_message(
    secret_key_bytes: bytes,
    *,
    message_id: str,
    conversation_id: str,
    root_task_id: str,
    kind: str,
    to: Mapping[str, Any],
    budget: Mapping[str, Any],
    idempotency_key: str,
    payload: Mapping[str, Any],
    parent_message_id: str | None = None,
    sender: Mapping[str, Any] | None = None,
    from_: Mapping[str, Any] | None = None,
    lineage: list[str] | None = None,
    hop_count: int | None = None,
    max_hops: int = A2A_DEFAULT_MAX_HOPS,
    issued_at: int | float | None = None,
    expires_at: int | float | None = None,
    ttl_sec: int | float = 120,
    nonce: str | None = None,
) -> dict[str, Any]:
    """Mint and sign one canonical ``a2a-msg-ed25519/1`` envelope.

    ``sender`` (or alias ``from_``) supplies ``host_id``, ``ws_id``, and
    ``persona``. Its ``did`` is always derived from the signing secret; a
    contradictory supplied non-null DID fails closed.
    """
    if sender is not None and from_ is not None:
        raise A2AWireError("sender: pass either sender or from_, not both")
    sender_input = sender if sender is not None else from_
    if sender_input is None:
        raise A2AWireError("sender: missing required endpoint object")
    if not isinstance(sender_input, Mapping):
        raise _err("sender", "must be a JSON object")
    signer = did_from_secret(secret_key_bytes, A2ASignatureError)
    sender_obj = _mapping_copy(sender_input, "sender")
    if sender_obj.get("did") is not None and sender_obj["did"] != signer:
        raise _err("sender.did", "does not match signing secret", A2ASignatureError)
    sender_obj["did"] = signer
    if issued_at is None:
        issued_at = int(time.time())
    issued_at = _epoch_seconds(issued_at, "issued_at")
    if expires_at is None:
        if (not isinstance(ttl_sec, (int, float)) or isinstance(ttl_sec, bool)
                or not math.isfinite(ttl_sec) or ttl_sec <= 0):
            raise _err("ttl_sec", "must be a finite positive number")
        expires_at = issued_at + ttl_sec
    sender_hop = _hop(str(sender_obj.get("persona")), str(sender_obj.get("ws_id")))
    if lineage is not None and not isinstance(lineage, list):
        raise _err("lineage", "must be a list of hop strings")
    lineage_out = list(lineage) if lineage is not None else [sender_hop]
    body: dict[str, Any] = {
        "v": A2A_MSG_PROFILE,
        "message_id": message_id,
        "conversation_id": conversation_id,
        "root_task_id": root_task_id,
        "parent_message_id": parent_message_id,
        "kind": kind,
        "from": sender_obj,
        "to": _mapping_copy(to, "to"),
        "lineage": lineage_out,
        "hop_count": (len(lineage_out) - 1) if hop_count is None else hop_count,
        "max_hops": max_hops,
        "budget": _mapping_copy(budget, "budget"),
        "idempotency_key": idempotency_key,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "nonce": nonce if nonce is not None else uuid.uuid4().hex,
        "payload_sha256": "",
        "payload": _mapping_copy(payload, "payload"),
    }
    try:
        payload_canonical = canonical_json_bytes(body["payload"])
    except WireError as exc:
        raise _err("$.payload", f"value is not canonical JSON: {exc}") from exc
    body["payload_sha256"] = hashlib.sha256(payload_canonical).hexdigest()
    shape = dict(body, auth={"v": A2A_MSG_PROFILE, "signer": signer, "sig": "A" * 86})
    _validate_message_shape(shape)
    body["auth"] = {
        "v": A2A_MSG_PROFILE,
        "signer": signer,
        "sig": sign_ed25519(secret_key_bytes, _message_preimage(body), A2ASignatureError),
    }
    return body


def verify_a2a_message(
    env: Any,
    *,
    now: int | float | None = None,
    skew_sec: int | float = 60,
    trusted_signers=None,
    verify_fn=None,
) -> dict[str, Any]:
    """Validate schema, limits, trust, time, lineage, digest, and signature.

    ``verify_fn`` is an optional test/consumer hook called as
    ``verify_fn(signer, preimage, sig)``. It may return ``None``/truthy on
    success or raise; falsey non-``None`` results and exceptions fail closed.
    """
    out = _validate_message_shape(env)
    _check_message_auth_binding(out, trusted_signers)
    _check_message_time(out, now, skew_sec)
    _verify_signature(out["auth"]["signer"], _message_preimage(out), out["auth"]["sig"], verify_fn)
    return out


def _count(value: Any, path: str) -> int:
    return _int_at_least(value, path, 0)


def validate_a2a_transition(
    parent_env: Any,
    child_env: Any,
    *,
    conversation_msg_count: int = 0,
    parent_fanout_count: int = 0,
) -> dict[str, Any]:
    """Validate one pure parent-to-child A2A transition and return the child.

    Both envelopes are shape/digest/auth-binding checked without wall-clock
    expiry or signature verification, keeping transition validation pure and
    deterministic for stored historical envelopes. Ingress code must still call
    :func:`verify_a2a_message` for cryptographic and time-trust admission.
    """
    parent = _validate_message_shape(parent_env)
    child = _validate_message_shape(child_env)
    conversation_msg_count = _count(conversation_msg_count, "conversation_msg_count")
    parent_fanout_count = _count(parent_fanout_count, "parent_fanout_count")

    if child["conversation_id"] != parent["conversation_id"]:
        raise _err("$.child.conversation_id", "must match parent conversation_id")
    if child["root_task_id"] != parent["root_task_id"]:
        raise _err("$.child.root_task_id", "must match parent root_task_id")
    if child["parent_message_id"] != parent["message_id"]:
        raise _err("$.child.parent_message_id", "must equal parent message_id")

    for label, path in (("max_messages", "$.child.budget.max_messages"),
                        ("max_fanout", "$.child.budget.max_fanout")):
        if child["budget"][label] > parent["budget"][label]:
            raise _err(path, "child cannot loosen parent budget", A2ALoopGuardError)
    if child["max_hops"] > parent["max_hops"]:
        raise _err("$.child.max_hops", "child cannot loosen parent max_hops", A2ALoopGuardError)
    if conversation_msg_count >= child["budget"]["max_messages"]:
        raise _err("conversation_msg_count", "conversation message budget exhausted", A2ALoopGuardError)

    if child["kind"] == "request":
        if child["hop_count"] != parent["hop_count"] + 1:
            raise _err("$.child.hop_count", "request child must increment parent hop_count by one", A2ALoopGuardError)
        if child["hop_count"] > child["max_hops"]:
            raise _err("$.child.hop_count", "request child exceeds max_hops", A2ALoopGuardError)
        child_sender_hop = _hop(child["from"]["persona"], child["from"]["ws_id"])
        if child_sender_hop in parent["lineage"]:
            raise _err("$.child.lineage", "request sender retry would close a lineage cycle", A2ALoopGuardError)
        expected_lineage = parent["lineage"] + [child_sender_hop]
        if child["lineage"] != expected_lineage:
            raise _err("$.child.lineage", "request child lineage must append exactly its sender hop", A2ALoopGuardError)
        child_target_hop = _hop(child["to"]["persona"], child["to"]["ws_id"])
        if child_target_hop in child["lineage"]:
            raise _err("$.child.to", "request target would close a lineage cycle", A2ALoopGuardError)
        if parent_fanout_count >= child["budget"]["max_fanout"]:
            raise _err("parent_fanout_count", "parent fanout budget exhausted", A2ALoopGuardError)
    elif child["kind"] not in _RESPONSE_KINDS:
        raise _err("$.child.kind", "unsupported transition child kind")
    _check_message_auth_binding(parent)
    _check_message_auth_binding(child)
    return child


def _validate_claim_shape(claim: Any) -> dict[str, Any]:
    obj = _object(claim, "$")
    _exact_keys(obj, _CLAIM_KEYS, _CLAIM_KEYS, "$")
    if obj["v"] != A2A_CLAIM_PROFILE:
        raise _err("$.v", f"must be {A2A_CLAIM_PROFILE!r}")
    out = dict(obj)
    for key in ("claim_id", "message_id", "ws_id", "persona", "claimer_device_id"):
        _nonempty_text(out[key], f"$.{key}")
    validate_did_key(out["claimer_did"], A2AWireError, "$.claimer_did")
    _int_at_least(out["fence_token"], "$.fence_token", 1)
    _int_in_range(out["lease_sec"], "$.lease_sec", 1, A2A_MAX_LEASE_SEC)
    issued_at = _epoch_seconds(out["issued_at"], "$.issued_at")
    expires_at = _epoch_seconds(out["expires_at"], "$.expires_at")
    if expires_at != issued_at + out["lease_sec"]:
        raise _err("$.expires_at", "must exactly equal issued_at + lease_sec")
    if not isinstance(out["nonce"], str) or len(out["nonce"]) < 16:
        raise _err("$.nonce", "must be text with length >= 16")
    _validate_auth(out["auth"], A2A_CLAIM_PROFILE)
    return out


def _claim_preimage(claim: Mapping[str, Any]) -> bytes:
    return _CLAIM_PREIMAGE_PREFIX + _canonical_or_error(_unsigned(claim))


def sign_a2a_claim(
    secret_key_bytes: bytes,
    *,
    claim_id: str,
    message_id: str,
    ws_id: str,
    persona: str,
    claimer_device_id: str,
    fence_token: int,
    lease_sec: int,
    issued_at: int | float | None = None,
    nonce: str | None = None,
) -> dict[str, Any]:
    """Mint and sign one canonical ``a2a-claim-ed25519/1`` lease claim."""
    if issued_at is None:
        issued_at = int(time.time())
    issued_at = _epoch_seconds(issued_at, "issued_at")
    lease_sec = _int_in_range(lease_sec, "lease_sec", 1, A2A_MAX_LEASE_SEC)
    claimer_did = did_from_secret(secret_key_bytes, A2ASignatureError)
    body: dict[str, Any] = {
        "v": A2A_CLAIM_PROFILE,
        "claim_id": claim_id,
        "message_id": message_id,
        "ws_id": ws_id,
        "persona": persona,
        "claimer_device_id": claimer_device_id,
        "claimer_did": claimer_did,
        "fence_token": fence_token,
        "lease_sec": lease_sec,
        "issued_at": issued_at,
        "expires_at": issued_at + lease_sec,
        "nonce": nonce if nonce is not None else uuid.uuid4().hex,
    }
    shape = dict(body, auth={"v": A2A_CLAIM_PROFILE, "signer": claimer_did, "sig": "A" * 86})
    _validate_claim_shape(shape)
    body["auth"] = {
        "v": A2A_CLAIM_PROFILE,
        "signer": claimer_did,
        "sig": sign_ed25519(secret_key_bytes, _claim_preimage(body), A2ASignatureError),
    }
    return body


def verify_a2a_claim(
    claim: Any,
    *,
    now: int | float | None = None,
    skew_sec: int | float = 60,
    trusted_signers=None,
    verify_fn=None,
) -> dict[str, Any]:
    """Validate schema, signer binding/trust, lease time, and signature."""
    out = _validate_claim_shape(claim)
    if out["auth"]["signer"] != out["claimer_did"]:
        raise _err("$.auth.signer", "must exactly match $.claimer_did", A2ASignatureError)
    if trusted_signers is not None and not _contains(trusted_signers, out["auth"]["signer"], "trusted_signers"):
        raise _err("$.auth.signer", "signer is not trusted", A2ASignatureError)
    now, skew_sec = _validate_time_controls(now, skew_sec)
    if out["issued_at"] > now + skew_sec:
        raise _err("$.issued_at", "claim is not yet valid", A2AExpiryError)
    if now > out["expires_at"] + skew_sec:
        raise _err("$.expires_at", "claim is expired", A2AExpiryError)
    _verify_signature(out["auth"]["signer"], _claim_preimage(out), out["auth"]["sig"], verify_fn)
    return out


def claim_winner(claim_a: Mapping[str, Any], claim_b: Mapping[str, Any]) -> Mapping[str, Any]:
    """Return the deterministic split-brain winner between two claims."""
    for claim, path in ((claim_a, "claim_a"), (claim_b, "claim_b")):
        if not isinstance(claim, Mapping):
            raise _err(path, "must be a claim object")
        _int_at_least(claim.get("fence_token"), f"{path}.fence_token", 1)
        _nonempty_text(claim.get("claimer_device_id"), f"{path}.claimer_device_id")
        _nonempty_text(claim.get("claim_id"), f"{path}.claim_id")
    key_a = (claim_a["fence_token"], claim_a["claimer_device_id"], claim_a["claim_id"])
    key_b = (claim_b["fence_token"], claim_b["claimer_device_id"], claim_b["claim_id"])
    if key_a[0] != key_b[0]:
        return claim_a if key_a[0] > key_b[0] else claim_b
    return claim_a if (key_a[1], key_a[2]) <= (key_b[1], key_b[2]) else claim_b
