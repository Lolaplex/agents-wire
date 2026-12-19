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


class GrantError(WireError):
    """A signed workspace grant violates its wire or trust contract."""


class DispatchError(WireError):
    """A signed remote dispatch envelope violates its wire or trust contract."""


class SnapshotError(WireError):
    """A signed snapshot envelope violates its wire or trust contract."""


class CryptoError(WireError):
    """E2E key wrapping or op payload encryption fails closed."""


class FederationError(WireError):
    """A cross-klanker federation wire object violates its contract."""
