"""Transaction op and hard-delete vocabulary."""
from __future__ import annotations

import hashlib
import hmac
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
    kind ``attr_hmac``: keyed value-scoped tombstone identified by
    HMAC-SHA256[:32 hex] under a versioned redaction key (``key_gen``).
    kind ``attr_spec``: legacy plaintext ``attr:a[=v]`` form; receivers must
    convert the value to its fingerprint before replay/persisting tombstones.
    """

    kind: str
    target: str
    value: str | None = None
    key_gen: int | None = None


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


def keyed_value_fingerprint(attr: str, value: str, key: bytes) -> str:
    """HMAC-SHA256[:32 hex] of one exact ``attr``/``value`` pair under ``key``.

    The attr name is part of the keyed input so equal values under different
    attrs never share a tombstone fingerprint (cross-attr domain separation).
    128 bits of keyed fingerprint: plaintext never rides the envelope, while
    a receiver holding the generation key can confirm membership exactly.
    """
    if not isinstance(attr, str) or not attr:
        raise EnvelopeError("keyed scrub fingerprint attr must be non-empty text")
    if not isinstance(value, str):
        raise EnvelopeError("keyed scrub fingerprint value must be text")
    if not isinstance(key, bytes) or len(key) < 16:
        raise EnvelopeError("keyed scrub fingerprint key must be at least 16 bytes")
    return hmac.new(key, f"{attr}\x00{value}".encode("utf-8"), hashlib.sha256).hexdigest()[:32]


def encode_attr_hmac_scrub(attr: str, value: str, key: bytes, *, gen: int = 1) -> str:
    """Encode the keyed wire-safe attr scrub note ``attr-hmac:v<gen>:<attr>:<hex32>``."""
    if not isinstance(gen, int) or isinstance(gen, bool) or gen < 1:
        raise EnvelopeError("scrub key generation must be a positive integer")
    return f"attr-hmac:v{gen}:{attr}:{keyed_value_fingerprint(attr, value, key)}"


def parse_scrub_note(note: object) -> ScrubTarget:
    """Parse a scrub note, preserving the legacy plaintext-spec distinction."""
    if not isinstance(note, str) or not note.strip():
        raise EnvelopeError("scrub note must be non-empty text")
    target = note.strip()
    if target.startswith("attr-hmac:v"):
        rest = target[len("attr-hmac:v"):]
        gen_text, sep, remainder = rest.partition(":")
        if not sep or not gen_text.isdigit():
            raise EnvelopeError(f"bad attr-hmac scrub note generation: {note!r}")
        gen = int(gen_text)
        if gen < 1:
            raise EnvelopeError("attr-hmac scrub key generation must be a positive integer")
        attr, sep, fingerprint = remainder.rpartition(":")
        if not sep or not attr or not fingerprint:
            raise EnvelopeError(f"bad attr-hmac scrub note: {note!r}")
        if len(fingerprint) != 32 or any(c not in "0123456789abcdef" for c in fingerprint):
            raise EnvelopeError("attr-hmac fingerprint must be lowercase HMAC-SHA256 hex[:32]")
        return ScrubTarget("attr_hmac", attr, fingerprint, key_gen=gen)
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
