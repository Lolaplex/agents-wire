"""Canonical UTF-8 JSON used before op-frame signing.

Profile ``oplog-canonical-json/1``:

* input must already be composed only of JSON values (dict/list/str/int/
  float/bool/None); non-string object keys and NaN/Infinity are refused;
* object members sort lexicographically by UTF-8 key bytes, not host
  collation and not Python code-point order;
* objects and arrays have no insignificant whitespace;
* strings are UTF-8, unescaped except for U+0000..U+001F, quotation mark,
  and reverse solidus; Python/JSON short escapes are used where available;
  the solidus is never escaped; lone surrogates are refused;
* integers use base-10 without leading zeros; booleans are not numbers;
* finite floats use the ECMAScript/RFC-8785-style shortest-round-trip
  number profile implemented in stdlib Python: integral finite values below
  1e21 are emitted as integers, fixed notation is used in [1e-6, 1e21),
  exponent notation outside that range has no leading exponent zeros, and
  signed zero is emitted as ``0``. Do not substitute a library-dependent
  ``json.dumps`` invocation;
* v1 datom rows are ordered canonically by UTF-8 byte tuple
  ``(e, a, v, added)`` with retraction (false) before assertion (true).
  Rows are not collapsed here: canonicalization is attr-registry-neutral
  and signing covers exactly the transmitted row multiset.

The output of :func:`canonical_json_bytes` is exact signing bytes. Hash it
with the signing algorithm chosen by a consuming frame-security layer.
"""
from __future__ import annotations

import json
import math
from typing import Any, Iterable, Mapping

from .errors import CanonicalizationError, EnvelopeError

CANONICALIZATION_PROFILE = "oplog-canonical-json/1"


def _utf8_key(s: str) -> bytes:
    try:
        return s.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise CanonicalizationError("object key contains a lone surrogate") from exc


def _validate_string(s: str, path: str) -> None:
    try:
        s.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise CanonicalizationError(f"{path}: lone surrogate is not canonical JSON") from exc


def _validate_json(value: Any, path: str = "$") -> None:
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, str):
        _validate_string(value, path)
        return
    if isinstance(value, int):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise CanonicalizationError(f"{path}: NaN and Infinity are not JSON canonical numbers")
        return
    if isinstance(value, list):
        for i, item in enumerate(value):
            _validate_json(item, f"{path}[{i}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise CanonicalizationError(f"{path}: object key {key!r} is not a string")
            _validate_string(key, path + ".<key>")
            _validate_json(item, f"{path}.{key}")
        return
    raise CanonicalizationError(f"{path}: {type(value).__name__} is not a JSON value")


def _escape_string(s: str) -> str:
    # ensure_ascii=False is deliberate: non-ASCII characters are canonical
    # UTF-8, while json still emits deterministic control/quote/backslash
    # escapes. Python uses lowercase hex digits in \u00xx escapes.
    return json.dumps(s, ensure_ascii=False, separators=(",", ":"))


def _number(value: int | float) -> str:
    if isinstance(value, bool):
        raise CanonicalizationError("bool is not a number")
    if isinstance(value, int):
        return str(value)
    if not math.isfinite(value):
        raise CanonicalizationError("NaN and Infinity are not canonical numbers")
    if value == 0:
        return "0"
    if value.is_integer() and abs(value) < 1e21:
        return str(int(value))
    out = repr(value).lower()
    if "e" not in out:
        return out

    mantissa, exponent_text = out.split("e", 1)
    exponent = int(exponent_text)
    negative = mantissa.startswith("-")
    unsigned_mantissa = mantissa[1:] if negative else mantissa

    # ECMAScript/JCS uses fixed decimal notation for [1e-6, 1e21),
    # whereas Python repr switches to scientific notation much earlier
    # for small values and large integers. Transform the same shortest
    # digits rather than changing rounding or precision.
    if -6 <= exponent < 21:
        digits = unsigned_mantissa.replace(".", "")
        decimal_pos = exponent + 1
        if decimal_pos <= 0:
            fixed = "0." + ("0" * (-decimal_pos)) + digits
        elif decimal_pos >= len(digits):
            fixed = digits + ("0" * (decimal_pos - len(digits)))
        else:
            fixed = digits[:decimal_pos] + "." + digits[decimal_pos:]
        if "." in fixed:
            fixed = fixed.rstrip("0").rstrip(".")
        return ("-" if negative else "") + fixed

    sign = ""
    exp_digits = exponent_text
    if exp_digits.startswith(("+", "-")):
        sign, exp_digits = exp_digits[0], exp_digits[1:]
    exp_digits = exp_digits.lstrip("0") or "0"
    if unsigned_mantissa.endswith(".0"):
        unsigned_mantissa = unsigned_mantissa[:-2]
    return ("-" if negative else "") + unsigned_mantissa + "e" + sign + exp_digits


def _encode(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return _escape_string(value)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return _number(value)
    if isinstance(value, list):
        return "[" + ",".join(_encode(item) for item in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value.keys(), key=_utf8_key)
        return "{" + ",".join(
            _escape_string(key) + ":" + _encode(value[key]) for key in keys
        ) + "}"
    raise CanonicalizationError(f"{type(value).__name__} is not a JSON value")


def canonical_json_text(value: Any) -> str:
    """Return canonical JSON text for a JSON value, or raise loudly."""
    _validate_json(value)
    return _encode(value)


def canonical_json_bytes(value: Any) -> bytes:
    """Return exact UTF-8 signing bytes for a JSON value."""
    return canonical_json_text(value).encode("utf-8")


def strict_json_loads(data: str | bytes) -> Any:
    """Parse JSON with the duplicate-key/non-finite rules of the spec.

    Python's default decoder silently keeps the last duplicate object member
    and accepts NaN/Infinity extensions. Both behaviors are forbidden here:
    a duplicate would make canonical signing bytes ambiguous, and non-finite
    numbers are not JSON values.
    """
    if isinstance(data, bytes):
        try:
            data = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CanonicalizationError("JSON input is not valid UTF-8") from exc
    if not isinstance(data, str):
        raise CanonicalizationError("JSON input must be str or bytes")

    def object_pairs(pairs):
        out = {}
        for key, value in pairs:
            if key in out:
                raise CanonicalizationError(f"duplicate JSON object key {key!r}")
            out[key] = value
        return out

    def bad_constant(name):
        raise CanonicalizationError(f"{name} is not a JSON canonical number")

    try:
        value = json.loads(data, object_pairs_hook=object_pairs, parse_constant=bad_constant)
    except json.JSONDecodeError as exc:
        raise CanonicalizationError(f"invalid JSON at line {exc.lineno} column {exc.colno}: {exc.msg}") from exc
    _validate_json(value)
    return value


def datom_sort_key(datom: Mapping[str, Any]) -> tuple[bytes, bytes, bytes, int]:
    """Canonical ordering key for one wire datom row."""
    try:
        e = datom["e"]
        a = datom["a"]
        v = datom["v"]
        added = datom["added"]
    except KeyError as exc:
        raise EnvelopeError(f"datom missing key {exc.args[0]!r}") from exc
    if not all(isinstance(x, str) for x in (e, a, v)) or not isinstance(added, bool):
        raise EnvelopeError("datom e/a/v must be strings and added must be bool")
    return (_utf8_key(e), _utf8_key(a), _utf8_key(v), 1 if added else 0)


def canonical_datoms(datoms: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Return wire datoms in canonical ordering.

    Ordering is byte-lexicographic over ``e``, ``a``, ``v``; for identical
    EAV triples a retraction sorts before an assertion. Rows themselves are
    not removed or merged. This makes byte ordering deterministic without
    making the spec depend on an attribute registry.
    """
    rows = [dict(d) for d in datoms]
    rows.sort(key=datom_sort_key)
    return rows


def canonicalize_v1_envelope(envelope: Mapping[str, Any]) -> dict[str, Any]:
    """Return the canonical signing object for a validated v1 envelope.

    The object contains exactly the contract fields. Datoms are canonically
    ordered. Unknown fields are not silently carried into signatures.
    """
    if envelope.get("v") != 1:
        raise EnvelopeError("canonicalize_v1_envelope requires v=1")
    return {
        "v": 1,
        "actor": envelope["actor"],
        "seq": envelope["seq"],
        "hlc": envelope["hlc"],
        "op": envelope["op"],
        "note": envelope.get("note"),
        "datoms": canonical_datoms(envelope.get("datoms", [])),
    }


def canonicalize_v2_envelope(envelope: Mapping[str, Any]) -> dict[str, Any]:
    """Return the canonical signing object for a validated v2 events envelope.

    Event order is significant stream order and is preserved. Keys inside
    every event object still sort canonically through canonical_json_bytes.
    """
    if envelope.get("v") != 2:
        raise EnvelopeError("canonicalize_v2_envelope requires v=2")
    return {
        "v": 2,
        "actor": envelope["actor"],
        "seq": envelope["seq"],
        "hlc": envelope["hlc"],
        "op": "events",
        "note": envelope.get("note"),
        "events": [dict(e) for e in envelope.get("events", [])],
    }


def canonical_envelope_bytes(envelope: Mapping[str, Any]) -> bytes:
    """Exact canonical bytes for a v1 or v2 envelope."""
    version = envelope.get("v")
    if version == 1:
        return canonical_json_bytes(canonicalize_v1_envelope(envelope))
    if version == 2:
        return canonical_json_bytes(canonicalize_v2_envelope(envelope))
    raise EnvelopeError(f"unsupported envelope version {version!r}")
