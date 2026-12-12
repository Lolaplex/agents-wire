"""Transaction op and hard-delete vocabulary."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

from .errors import EnvelopeError

TX_OPS = ("assert", "evolve", "split", "merge", "correct", "retire", "scrub")
DATOM_OPS = tuple(op for op in TX_OPS if op != "scrub")

# Capability classes are contract labels, not enforcement. Consuming stores
# and transports must bind them to signer/authorization policy before they
# become security boundaries.
CAPABILITY_CLASSES = {
    "assert": "collaborative-write",
    "evolve": "schema-owner",
    "split": "schema-owner",
    "merge": "schema-owner",
    "correct": "schema-owner",
    "retire": "owner-lifecycle",
    "scrub": "privileged-redaction",
}

NEVER_SYNC_PREFIXES = ("local:", "secret:", "vault:", "host:")


@dataclass(frozen=True)
class ScrubTarget:
    """Parsed scrub-note target.

    kind ``entity``: target is an entity id.
    kind ``attr``: whole-attribute tombstone.
    kind ``attr_hash``: value-scoped tombstone identified by sha256[:12].
    kind ``attr_spec``: legacy plaintext ``attr:a[=v]`` form; receivers must
    convert the value to its fingerprint before replay/persisting tombstones.
    """

    kind: str
    target: str
    value: str | None = None


def require_tx_op(op: object) -> str:
    if op not in TX_OPS:
        raise EnvelopeError(f"bad tx op {op!r}; expected one of {TX_OPS}")
    return str(op)


def never_syncable_attr(attr: str) -> bool:
    """Case-insensitive never-sync prefix predicate."""
    return attr.lower().startswith(NEVER_SYNC_PREFIXES)


def value_fingerprint(value: str) -> str:
    """sha256[:12] of the exact wire value text, UTF-8 encoded."""
    if not isinstance(value, str):
        raise EnvelopeError("scrub value fingerprint input must be text")
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


def encode_entity_scrub(entity: str) -> str:
    if not isinstance(entity, str) or not entity.strip():
        raise EnvelopeError("entity scrub target must be non-empty text")
    return entity.strip()


def encode_attr_scrub(attr: str, value: str | None = None) -> str:
    """Encode the wire-safe attr scrub note.

    Whole attr: ``attr:<attr>``. Value-scoped: ``attr-hash:<attr>:<hash>``;
    plaintext values never belong on the broadcast envelope.
    """
    if not isinstance(attr, str) or not attr:
        raise EnvelopeError("attr scrub target must be non-empty text")
    if value is None:
        return f"attr:{attr}"
    return f"attr-hash:{attr}:{value_fingerprint(value)}"


def parse_scrub_note(note: object) -> ScrubTarget:
    """Parse a scrub note, preserving the legacy plaintext-spec distinction."""
    if not isinstance(note, str) or not note.strip():
        raise EnvelopeError("scrub note must be non-empty text")
    target = note.strip()
    if target.startswith("attr-hash:"):
        attr, sep, fingerprint = target[len("attr-hash:"):].rpartition(":")
        if not sep or not attr or not fingerprint:
            raise EnvelopeError(f"bad attr-hash scrub note: {note!r}")
        if len(fingerprint) != 12 or any(c not in "0123456789abcdef" for c in fingerprint):
            raise EnvelopeError("attr-hash fingerprint must be lowercase sha256 hex[:12]")
        return ScrubTarget("attr_hash", attr, fingerprint)
    if target.startswith("attr:"):
        spec = target[len("attr:"):]
        attr, eq, value = spec.partition("=")
        if not attr:
            raise EnvelopeError(f"bad attr scrub note: {note!r}")
        return ScrubTarget("attr_spec", attr, value if eq else None)
    return ScrubTarget("entity", target)


def scrub_cutoff_invariant(ord_key: str, cutoff: str) -> bool:
    """The purge/gate membership invariant: lexical ord <= cutoff."""
    return ord_key <= cutoff
