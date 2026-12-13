"""Spec error types. Validation failures are intentionally loud."""
from __future__ import annotations


class WireError(ValueError):
    """Base class for wire contract violations."""


OplogSpecError = WireError


class EnvelopeError(WireError):
    """A wire envelope or frame violates the contract."""


class CanonicalizationError(WireError):
    """A value cannot be represented in the canonical signing profile."""


class HlcError(WireError):
    """An HLC value violates the ordering-key contract."""


class ActorError(WireError):
    """An origin actor violates the actor grammar."""


class ManifestError(WireError):
    """A synced-attribute manifest violates its schema."""
