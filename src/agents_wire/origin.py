"""Origin and actor grammar.

Transport dedupe identity is exactly ``(origin_actor, origin_seq)``. A v1
envelope carries these fields as ``actor`` and ``seq``. The actor is either:

* a bare node id for ordinary locally minted store txs (examples:
  ``host_abc``, ``device-1``); or
* a classified projection actor ``kind@node:rest``.

Classified local actor kinds are ``proj``, ``import``, ``bind``, ``notif``,
``map``, ``board``, ``state``, and ``relay``. ``relay`` joined the local
kinds with klanker#327 (klanker commit ``ca3ff9d``): relay's storeproj lane
mints ``relay@<node>:<session>`` session/persona lifecycle tombstones and
those writes are local projections of the node that owns them, so they
drain through the same local-origin lane as every other projection class.

Echo suppression is transport policy, not semantic dedupe. The durable
semantic dedupe key remains the origin pair. The helpers here only decide
whether an operation is locally originated for fan-out filtering.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, Tuple

from .errors import ActorError

LOCAL_ACTOR_KINDS = ("proj", "import", "bind", "notif", "map", "board", "state", "relay")
RECOGNIZED_ACTOR_KINDS = LOCAL_ACTOR_KINDS

# Plane-specific signer identity contract for the future signed-frame layer.
# These are normative labels only: this package does not implement keys or
# authorization. Workspace-plane frames must be bound to a workspace member
# grant held by the signing device; user-plane frames must be bound to the
# user DID, never merely to workspace membership.
SIGNER_IDENTITY_RULES = {
    "workspace": "workspace-member-grant",
    "user": "user-did",
    "core": "operator-grant",
}
_ACTOR_RE = re.compile(r"^(?P<kind>[A-Za-z][A-Za-z0-9_-]*)@(?P<node>[^:@\s]+):(?P<rest>\S.*)$")
_BARE_NODE_RE = re.compile(r"^[^\s:@]{1,128}$")


@dataclass(frozen=True)
class Actor:
    raw: str
    kind: str | None
    node: str
    rest: str = ""

    @property
    def classified(self) -> bool:
        return self.kind is not None

    @property
    def local_class(self) -> bool:
        return self.kind in LOCAL_ACTOR_KINDS


def parse_actor(raw: object) -> Actor:
    """Parse/validate an origin actor or raise :class:`ActorError`."""
    if not isinstance(raw, str) or not raw:
        raise ActorError("origin actor must be a non-empty string")
    match = _ACTOR_RE.match(raw)
    if match:
        return Actor(raw=raw, kind=match.group("kind"), node=match.group("node"), rest=match.group("rest"))
    if _BARE_NODE_RE.match(raw):
        return Actor(raw=raw, kind=None, node=raw)
    raise ActorError(f"bad origin actor shape: {raw!r}")


def make_actor(kind: str, node: str, rest: str) -> str:
    """Construct a classified actor and validate the result."""
    raw = f"{kind}@{node}:{rest}"
    actor = parse_actor(raw)
    if actor.kind is None:
        raise ActorError(f"failed to construct classified actor: {raw!r}")
    return raw


def origin_identity(actor: object, seq: object) -> tuple[str, int]:
    """Validate and return the durable ``(origin_actor, origin_seq)`` key."""
    parsed = parse_actor(actor)
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
        raise ActorError("origin_seq must be a non-negative integer")
    return parsed.raw, seq


def local_origin_prefixes(node: str) -> tuple[str, ...]:
    """Exact local classified-origin prefixes for one node."""
    return tuple(f"{kind}@{node}:" for kind in LOCAL_ACTOR_KINDS)


def is_local_origin(actor: object, node: str, local_prefixes: Iterable[str] = ()) -> bool:
    """Transport echo-filter predicate for a locally originated operation.

    Local means absent/empty (store-local row), exactly this node id, or an
    actor under one of the exact local prefixes. Prefix arguments must be a
    non-string iterable; passing one string would silently iterate chars and
    is therefore rejected.
    """
    if isinstance(local_prefixes, (str, bytes)):
        raise TypeError("local_prefixes must be a non-string iterable of prefixes")
    if actor in (None, ""):
        return True
    if not isinstance(actor, str):
        return False
    if actor == node:
        return True
    prefixes = tuple(local_prefixes) or local_origin_prefixes(node)
    return any(actor.startswith(prefix) for prefix in prefixes if prefix)


def should_suppress_echo(
    actor: object,
    *,
    peer: str,
    exclude_origin_prefixes: Iterable[str] = (),
) -> bool:
    """True when an op must not be sent to the peer that originated it."""
    if isinstance(exclude_origin_prefixes, (str, bytes)):
        raise TypeError("exclude_origin_prefixes must be a non-string iterable")
    return actor == peer or (
        isinstance(actor, str)
        and any(actor.startswith(prefix) for prefix in tuple(exclude_origin_prefixes) if prefix)
    )
