"""Hybrid logical clock contract.

Canonical ord shape: ``f"{ms:013d}.{counter:05d}.{node}"``.

* 13 zero-padded millisecond epoch digits dominate ordering;
* 5 zero-padded counter digits break same-millisecond ties;
* the normalized node part breaks remaining ties, making order total;
* lexical string ordering equals the logical order;
* 13-digit HLCs sort after legacy 12-digit backfill keys;
* remote observation is clamped at :data:`MAX_DRIFT_MS` ahead of local wall
  time so a skewed peer cannot pin the fleet clock in the future;
* counter is capped at 99999 because a six-digit rendering would break the
  fixed-width lexical contract; overflow advances the millisecond.

This is a verbatim contract port of ``agents_store.hlc`` plus the one
sanctioned seq/fresh-ord helper pair. ``fresh_ord`` deliberately seeds only
from values matching :data:`HLC_GLOB`; scanning arbitrary ``MAX(ord)`` is
not correct because malformed or legacy high-sorting keys can inflate the
seed forever. That makes the klanker copy semantically correct and the
agents-relay copy divergent.
"""
from __future__ import annotations

import hashlib
import re
import time

from .errors import HlcError

_RAW_NODE_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
_HLC_RE = re.compile(r"^\d{13}\.\d{5}\.[A-Za-z0-9_-]+$")

MAX_DRIFT_MS = 60_000
MAX_COUNTER = 99_999
HLC_GLOB = "[0-9]" * 13 + "." + "[0-9]" * 5 + ".*"


def normalize_node_id(raw: str) -> str:
    """Normalize any node id into the HLC node-part alphabet."""
    s = str(raw or "")
    if _RAW_NODE_RE.match(s):
        return s
    return "k_" + hashlib.sha256(s.encode("utf-8")).hexdigest()[:16]


def is_hlc(ord_key: object) -> bool:
    """True only for the strict wire HLC shape."""
    return isinstance(ord_key, str) and bool(_HLC_RE.match(ord_key))


def require_hlc(ord_key: object, *, allow_empty: bool = False) -> str:
    """Return a strict HLC or raise :class:`HlcError` loudly."""
    if allow_empty and ord_key == "":
        return ""
    if not is_hlc(ord_key):
        raise HlcError(f"bad HLC shape: {ord_key!r}")
    return str(ord_key)


def parse_hlc(ord_key: str) -> tuple[int, int, str]:
    """Parse ``(ms, counter, node)`` or raise for malformed input."""
    require_hlc(ord_key)
    ms, counter, node = ord_key.split(".", 2)
    return int(ms), int(counter), node


def parse_hlc_lenient(ord_key: str) -> tuple[int, int] | None:
    """``(ms, counter)`` for valid HLCs; ``None`` for legacy/garbage keys."""
    if not is_hlc(ord_key):
        return None
    ms, counter, _node = ord_key.split(".", 2)
    return int(ms), int(counter)


def format_hlc(ms: int, counter: int, node: str) -> str:
    """Format one HLC, validating width and normalized node shape."""
    if not isinstance(ms, int) or isinstance(ms, bool) or not 0 <= ms <= 9999999999999:
        raise HlcError(f"ms outside 13-digit range: {ms!r}")
    if not isinstance(counter, int) or isinstance(counter, bool) or not 0 <= counter <= MAX_COUNTER:
        raise HlcError(f"counter outside 5-digit range: {counter!r}")
    node = normalize_node_id(node)
    return f"{ms:013d}.{counter:05d}.{node}"


class Hlc:
    """Per-node clock. Callers serialize clock access in the write path."""

    def __init__(self, node_id: str):
        self.node = normalize_node_id(node_id)
        self._ms = 0
        self._counter = 0

    def tick(self) -> str:
        """Next ordering key for a local event."""
        ms = int(time.time() * 1000)
        if ms <= self._ms:
            if self._counter >= MAX_COUNTER:
                self._ms += 1
                self._counter = 0
            else:
                self._counter += 1
            ms = self._ms
        else:
            self._ms, self._counter = ms, 0
        return format_hlc(ms, self._counter, self.node)

    def observe(self, remote_ord: str) -> None:
        """Merge a remote key so future local ticks order after it."""
        parsed = parse_hlc_lenient(remote_ord)
        if parsed is None:
            return
        rms, rctr = parsed
        wall = int(time.time() * 1000)
        if rms > wall + MAX_DRIFT_MS:
            rms, rctr = wall + MAX_DRIFT_MS, 0
        if rms > self._ms or (rms == self._ms and rctr >= self._counter):
            if rctr >= MAX_COUNTER:
                self._ms, self._counter = rms + 1, 0
            else:
                self._ms, self._counter = rms, rctr + 1


def next_seq(conn, origin_actor: str) -> int:
    """Next ``origin_seq`` for an actor, continuing past stored history.

    ``conn`` is a duck-typed DB-API connection owned by the consumer. The
    spec does not implement persistence; it only standardizes the query
    contract already used by klanker and relay:

    ``SELECT MAX(origin_seq) FROM tx WHERE origin_actor = ?``.
    """
    row = conn.execute(
        "SELECT MAX(origin_seq) FROM tx WHERE origin_actor = ?",
        (origin_actor,),
    ).fetchone()
    return int(row[0] or 0) + 1 if row else 1


def fresh_ord_from_max(max_ord: str | None, node: str, *, now_ms: int | None = None) -> str:
    """Mint an ord strictly above the maximum existing valid HLC millisecond.

    Only the millisecond head of an already valid-shape HLC seed participates.
    The result uses counter zero. Wall time wins unless the existing head is
    already at/after it, in which case the result is head + 1 millisecond.
    """
    ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
    head = str(max_ord).split(".", 1)[0] if max_ord else ""
    if max_ord and is_hlc(str(max_ord)) and head.isdigit():
        ms = max(ms, int(head) + 1)
    return format_hlc(ms, 0, node)


def fresh_ord(conn, node: str, *, now_ms: int | None = None) -> str:
    """Sanctioned store-seeded fresh ordering key.

    The scan is restricted with :data:`HLC_GLOB`. This is the klanker
    semantics: invalid/legacy ord values must never inflate the seed. The
    relay implementation's unfiltered ``MAX(ord)`` is a documented divergence
    and is not the contract.
    """
    max_valid = None
    # HLC_GLOB is a width/prefix filter, not a full validator for the node
    # alphabet (SQLite GLOB cannot express the complete strict shape). Scan
    # descending candidates and use the first strict HLC so malformed high-
    # sorting legacy keys cannot either inflate the seed or hide valid HLCs
    # beneath them. This tightens the klanker implementation in the direction
    # of its documented invariant while retaining the crucial HLC-only filter.
    for row in conn.execute(
        "SELECT ord FROM datom WHERE ord GLOB ? ORDER BY ord DESC",
        (HLC_GLOB,),
    ):
        if is_hlc(row[0]):
            max_valid = row[0]
            break
    return fresh_ord_from_max(max_valid, node, now_ms=now_ms)


def compare_ord(a: str, b: str) -> int:
    """Lexical ordering comparator contract (-1/0/1)."""
    return (a > b) - (a < b)
