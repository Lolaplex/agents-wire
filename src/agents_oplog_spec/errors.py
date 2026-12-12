"""Spec error types. Validation failures are intentionally loud."""
from __future__ import annotations


class OplogSpecError(ValueError):
    """Base class for op-log contract violations."""


class EnvelopeError(OplogSpecError):
    """A wire envelope or frame violates the contract."""


class CanonicalizationError(OplogSpecError):
    """A value cannot be represented in the canonical signing profile."""


class HlcError(OplogSpecError):
    """An HLC value violates the ordering-key contract."""


class ActorError(OplogSpecError):
    """An origin actor violates the actor grammar."""


class ManifestError(OplogSpecError):
    """A synced-attribute manifest violates its schema."""
