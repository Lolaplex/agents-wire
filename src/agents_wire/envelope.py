"""Wire envelope and frame validation.

The validators are intentionally stricter than today's ``opdist.receive``
loop: malformed input raises :class:`EnvelopeError` with a path-like reason
instead of being silently skipped. A consumer that wants per-frame batch
survival must catch this error, count/refuse that one frame, and continue;
the spec does not authorize mutating malformed frames into valid ones.

Envelope ``v`` is the wire envelope major version. It is not the store SQLite
schema version and not this Python package's semver version.
"""
from __future__ import annotations

from typing import Any, Mapping

from .canon import strict_json_loads
from .errors import EnvelopeError
from .hlc import is_hlc
from .ops import TX_OPS, parse_scrub_note, require_tx_op

ENVELOPE_VERSION = 1
EVENTS_ENVELOPE_VERSION = 2
BATCH_VERSION = 1

V1_KEYS = {"v", "actor", "seq", "hlc", "op", "note", "datoms", "auth"}
V2_KEYS = {"v", "actor", "seq", "hlc", "op", "note", "events", "auth"}
BATCH_KEYS = {"v", "ws", "user", "batch_cursor", "envelopes"}
ACK_KEYS = {"ws", "user", "cursor", "kind"}
RESYNC_KEYS = {"ws", "user"}


def _err(path: str, message: str) -> EnvelopeError:
    return EnvelopeError(f"{path}: {message}")


def _object(value: Any, path: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise _err(path, "must be a JSON object")
    return value


def _exact_keys(obj: Mapping[str, Any], allowed: set[str], required: set[str], path: str) -> None:
    missing = required - set(obj)
    if missing:
        raise _err(path, f"missing required key(s) {sorted(missing)}")
    unknown = set(obj) - allowed
    if unknown:
        raise _err(path, f"unknown key(s) {sorted(unknown)}")


def _actor(value: Any, path: str) -> str:
    if not isinstance(value, str) or not value:
        raise _err(path, "actor must be a non-empty string")
    return value


def _seq(value: Any, path: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise _err(path, "seq must be a non-negative integer")
    return value


def _note(value: Any, path: str) -> str | None:
    if value is not None and not isinstance(value, str):
        raise _err(path, "note must be a string or null")
    return value


def _hlc(value: Any, path: str, *, strict_nonempty: bool = False) -> str:
    if not isinstance(value, str):
        raise _err(path, "hlc must be a string")
    if strict_nonempty and not value:
        raise _err(path, "hlc must be non-empty")
    if value and not is_hlc(value):
        raise _err(path, f"hlc has invalid canonical shape {value!r}")
    return value


def parse_datom(value: Any, path: str = "$.datoms[i]") -> dict[str, Any]:
    """Validate one wire datom object and return a shallow copy."""
    obj = _object(value, path)
    _exact_keys(obj, {"e", "a", "v", "added"}, {"e", "a", "v", "added"}, path)
    for key in ("e", "a", "v"):
        if not isinstance(obj[key], str):
            raise _err(f"{path}.{key}", "must be a string")
    if not isinstance(obj["added"], bool):
        raise _err(f"{path}.added", "must be a boolean; no truthy coercion")
    return dict(obj)


def _optional_auth(obj: Mapping[str, Any]) -> dict[str, Any] | None:
    """Validate the optional signature object or return None when absent.

    Imported lazily: ``signing`` depends on this module for envelope
    validation, so the dependency direction must stay one-way at module load.
    """
    if "auth" not in obj:
        return None
    from .signing import validate_auth

    return validate_auth(obj["auth"], "$.auth")


def validate_v1_envelope(value: Any, *, strict_hlc: bool = False) -> dict[str, Any]:
    """Validate a v1 datom operation envelope.

    ``strict_hlc=False`` preserves the interoperable pre-v6 allowance for an
    empty HLC string. Nonempty HLCs are always strict shape. ``strict_hlc``
    is available for new signed profiles that want to forbid legacy fallback.
    Unknown keys are refused so canonical signing cannot hide unsigned data.
    """
    obj = _object(value, "$")
    _exact_keys(obj, V1_KEYS, {"v", "actor", "seq", "hlc", "op", "note", "datoms"}, "$")
    if obj["v"] != ENVELOPE_VERSION:
        raise _err("$.v", "must be 1 for a datom operation envelope")
    actor = _actor(obj["actor"], "$.actor")
    seq = _seq(obj["seq"], "$.seq")
    hlc = _hlc(obj["hlc"], "$.hlc", strict_nonempty=strict_hlc)
    op = obj["op"]
    if op in (None, ""):
        # This is the one compatibility normalization current opdist makes.
        op = "assert"
    try:
        op = require_tx_op(op)
    except EnvelopeError as exc:
        raise _err("$.op", str(exc)) from exc
    note = _note(obj["note"], "$.note")
    datoms_value = obj["datoms"]
    if not isinstance(datoms_value, list):
        raise _err("$.datoms", "must be an array")
    datoms = [parse_datom(d, f"$.datoms[{i}]") for i, d in enumerate(datoms_value)]
    if op == "scrub":
        try:
            parse_scrub_note(note)
        except EnvelopeError as exc:
            raise _err("$.note", str(exc)) from exc
        if datoms:
            raise _err("$.datoms", "scrub operations carry their target in note and must have an empty datom array")
    elif not datoms:
        # Current stores do not emit empty non-scrub ops. Accepting them on
        # input would create cursor-advancing noise with no semantic payload.
        raise _err("$.datoms", "non-scrub operations must carry at least one datom")
    out = {
        "v": 1,
        "actor": actor,
        "seq": seq,
        "hlc": hlc,
        "op": op,
        "note": note,
        "datoms": datoms,
    }
    auth = _optional_auth(obj)
    if auth is not None:
        out["auth"] = auth
    return out


def validate_event(value: Any, path: str = "$.events[i]") -> dict[str, Any]:
    """Validate one typed first-party trace event row."""
    obj = _object(value, path)
    if not isinstance(obj.get("session"), str) or not obj["session"].strip():
        raise _err(f"{path}.session", "must be non-empty text")
    if not isinstance(obj.get("type"), str) or not obj["type"].strip():
        raise _err(f"{path}.type", "must be non-empty text")
    if not isinstance(obj.get("ts"), str) or not obj["ts"].strip():
        raise _err(f"{path}.ts", "must be non-empty text")
    if obj.get("sync_scope") not in ("workspace", "room"):
        raise _err(f"{path}.sync_scope", "must be 'workspace' or 'room'")
    if obj.get("origin_class") != "first_party":
        raise _err(f"{path}.origin_class", "must be 'first_party'")
    if obj.get("metadata") is not None and not isinstance(obj.get("metadata"), dict):
        raise _err(f"{path}.metadata", "must be an object or null")
    if not event_dedupe_key(obj):
        raise _err(path, "event requires event_id or natural_key")
    return dict(obj)


def validate_v2_envelope(value: Any, *, strict_hlc: bool = False) -> dict[str, Any]:
    """Validate a v2 typed-events envelope."""
    obj = _object(value, "$")
    _exact_keys(obj, V2_KEYS, {"v", "actor", "seq", "hlc", "op", "note", "events"}, "$")
    if obj["v"] != EVENTS_ENVELOPE_VERSION:
        raise _err("$.v", "must be 2 for a typed-events envelope")
    actor = _actor(obj["actor"], "$.actor")
    seq = _seq(obj["seq"], "$.seq")
    hlc = _hlc(obj["hlc"], "$.hlc", strict_nonempty=strict_hlc)
    if obj["op"] != "events":
        raise _err("$.op", "must be 'events'")
    note = _note(obj["note"], "$.note")
    rows = obj["events"]
    if not isinstance(rows, list):
        raise _err("$.events", "must be an array")
    events = [validate_event(row, f"$.events[{i}]") for i, row in enumerate(rows)]
    out = {
        "v": 2,
        "actor": actor,
        "seq": seq,
        "hlc": hlc,
        "op": "events",
        "note": note,
        "events": events,
    }
    auth = _optional_auth(obj)
    if auth is not None:
        out["auth"] = auth
    return out


def validate_envelope(value: Any, **kwargs) -> dict[str, Any]:
    """Dispatch on envelope major version."""
    obj = _object(value, "$")
    if obj.get("v") == ENVELOPE_VERSION:
        return validate_v1_envelope(obj, **kwargs)
    if obj.get("v") == EVENTS_ENVELOPE_VERSION:
        return validate_v2_envelope(obj, **kwargs)
    raise _err("$.v", f"unsupported envelope version {obj.get('v')!r}")


def event_dedupe_key(event: Mapping[str, Any]) -> str:
    event_id = str((event or {}).get("event_id") or "").strip()
    if event_id:
        return f"event:{event_id}"
    natural_key = str((event or {}).get("natural_key") or "").strip()
    if natural_key:
        return f"natural:{natural_key}"
    return ""


def transport_dedupe_key(envelope: Mapping[str, Any]) -> str:
    """Transport redelivery key ``actor:seq`` (not semantic event identity)."""
    return f"{envelope['actor']}:{envelope['seq']}"


def validate_batch(value: Any) -> dict[str, Any]:
    """Validate a batch frame.

    Shape: ``{"v":1, "ws" | "user": <scope>, "batch_cursor": n,
    "envelopes": [...]}``. Exactly one of ``ws`` or ``user`` must be present
    and non-empty. Nested envelopes are validated individually and returned in
    original order. ``batch_cursor`` is the sender-local tx cursor covered by
    this batch; it is not an acknowledgement until the receiver commits.
    """
    obj = _object(value, "$batch")
    _exact_keys(obj, BATCH_KEYS, {"v", "batch_cursor", "envelopes"}, "$batch")
    if obj["v"] != BATCH_VERSION:
        raise _err("$batch.v", "must be 1")
    has_ws = isinstance(obj.get("ws"), str) and bool(obj.get("ws"))
    has_user = isinstance(obj.get("user"), str) and bool(obj.get("user"))
    if has_ws == has_user:
        raise _err("$batch", "exactly one of ws or user must be a non-empty string")
    cursor = obj["batch_cursor"]
    if not isinstance(cursor, int) or isinstance(cursor, bool) or cursor < 0:
        raise _err("$batch.batch_cursor", "must be a non-negative integer")
    rows = obj["envelopes"]
    if not isinstance(rows, list):
        raise _err("$batch.envelopes", "must be an array")
    envelopes = []
    for i, env in enumerate(rows):
        try:
            envelopes.append(validate_envelope(env))
        except EnvelopeError as exc:
            raise _err(f"$batch.envelopes[{i}]", str(exc)) from exc
    out = {
        "v": 1,
        "batch_cursor": cursor,
        "envelopes": envelopes,
    }
    if has_ws:
        out["ws"] = obj["ws"]
    else:
        out["user"] = obj["user"]
    return out


def validate_ack(value: Any) -> dict[str, Any]:
    """Validate an acknowledgement payload.

    Ack rule: a receiver may send ``cursor`` only after the ingest commit for
    the whole batch lands with zero refusals/errors. A refusal withholds ack;
    the sender retains its cursor and redelivers. This deliberately trades
    duplicate delivery for a healable schema-skew path.
    """
    obj = _object(value, "$ack")
    _exact_keys(obj, ACK_KEYS, {"cursor"}, "$ack")
    cursor = obj["cursor"]
    if not isinstance(cursor, int) or isinstance(cursor, bool) or cursor < 0:
        raise _err("$ack.cursor", "must be a non-negative integer")
    has_ws = isinstance(obj.get("ws"), str) and bool(obj.get("ws"))
    has_user = isinstance(obj.get("user"), str) and bool(obj.get("user"))
    if has_ws == has_user:
        raise _err("$ack", "exactly one of ws or user must be a non-empty string")
    out = {"cursor": cursor}
    if has_ws:
        out["ws"] = obj["ws"]
    else:
        out["user"] = obj["user"]
    if "kind" in obj:
        if obj["kind"] != "event":
            raise _err("$ack.kind", "only 'event' is defined")
        out["kind"] = "event"
    return out


def validate_resync(value: Any) -> dict[str, Any]:
    """Validate a resync control payload.

    Current semantics reset the peer cursor to zero because no snapshot
    protocol exists. This is a compatibility contract, not an endorsement:
    once a nonzero compaction floor exists, zero remains below the floor, so
    integrators must implement snapshot+floor together before advancing it.
    """
    obj = _object(value, "$resync")
    _exact_keys(obj, RESYNC_KEYS, set(), "$resync")
    has_ws = isinstance(obj.get("ws"), str) and bool(obj.get("ws"))
    has_user = isinstance(obj.get("user"), str) and bool(obj.get("user"))
    if has_ws == has_user:
        raise _err("$resync", "exactly one of ws or user must be a non-empty string")
    return {"ws": obj["ws"]} if has_ws else {"user": obj["user"]}


def ack_permitted(stats: Mapping[str, Any]) -> bool:
    """Whether a receive result permits acknowledgement of its batch cursor.

    The contract is deliberately conservative: any refusal or error withholds
    the ack. Redelivery is not a bug in that state; it is the recovery mechanism
    that lets schema catch-up heal a formerly unknown attribute.
    """
    return not (int(stats.get("refused") or 0) or int(stats.get("errors") or 0))


def make_ack(plane: str, scope: str, cursor: int, *, stats: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Construct/validate an ack, refusing to emit one for a dirty batch."""
    if stats is not None and not ack_permitted(stats):
        raise EnvelopeError("ack withheld: batch had refusals or errors")
    key = {"workspace": "ws", "user": "user"}.get(plane)
    if key is None:
        raise EnvelopeError("plane must be 'workspace' or 'user'")
    return validate_ack({key: scope, "cursor": cursor})


def make_resync(plane: str, scope: str) -> dict[str, Any]:
    """Construct/validate a resync control payload."""
    key = {"workspace": "ws", "user": "user"}.get(plane)
    if key is None:
        raise EnvelopeError("plane must be 'workspace' or 'user'")
    return validate_resync({key: scope})


def parse_envelope_json(data: str | bytes, **kwargs) -> dict[str, Any]:
    """Strict-JSON parse then validate one v1/v2 envelope."""
    return validate_envelope(strict_json_loads(data), **kwargs)


def parse_batch_json(data: str | bytes) -> dict[str, Any]:
    """Strict-JSON parse then validate one batch frame."""
    return validate_batch(strict_json_loads(data))


def parse_ack_json(data: str | bytes) -> dict[str, Any]:
    """Strict-JSON parse then validate one acknowledgement frame."""
    return validate_ack(strict_json_loads(data))


def parse_resync_json(data: str | bytes) -> dict[str, Any]:
    """Strict-JSON parse then validate one resync control frame."""
    return validate_resync(strict_json_loads(data))
