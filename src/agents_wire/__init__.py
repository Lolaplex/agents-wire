"""Versioned Lolaplex op-log wire contract (stdlib only)."""
from __future__ import annotations

SPEC_VERSION = "0.1.0"
WIRE_DATOM_ENVELOPE_VERSION = 1
WIRE_EVENTS_ENVELOPE_VERSION = 2
WIRE_BATCH_VERSION = 1

from .canon import (  # noqa: E402
    CANONICALIZATION_PROFILE,
    canonical_datoms,
    canonical_envelope_bytes,
    canonical_json_bytes,
    canonical_json_text,
    canonicalize_v1_envelope,
    canonicalize_v2_envelope,
    strict_json_loads,
)
from .envelope import (  # noqa: E402
    ack_permitted,
    make_ack,
    make_resync,
    parse_ack_json,
    parse_batch_json,
    parse_envelope_json,
    parse_resync_json,
    validate_ack,
    validate_batch,
    validate_envelope,
    validate_resync,
    validate_v1_envelope,
    validate_v2_envelope,
)
from .errors import (  # noqa: E402
    ActorError,
    CanonicalizationError,
    EnvelopeError,
    HlcError,
    ManifestError,
    OplogSpecError,
    WireError,
)
from .hlc import (  # noqa: E402
    HLC_GLOB,
    MAX_COUNTER,
    MAX_DRIFT_MS,
    Hlc,
    format_hlc,
    fresh_ord,
    fresh_ord_from_max,
    is_hlc,
    next_seq,
    normalize_node_id,
    parse_hlc,
    require_hlc,
)
from .ops import (  # noqa: E402
    CAPABILITY_CLASSES,
    DATOM_OPS,
    NEVER_SYNC_PREFIXES,
    TX_OPS,
    encode_attr_hmac_scrub,
    encode_attr_scrub,
    encode_entity_scrub,
    keyed_value_fingerprint,
    parse_scrub_note,
    value_fingerprint,
)
from .signing import (  # noqa: E402
    AUTH_KEYS,
    SIG_DOMAIN,
    SIG_PROFILE,
    SIG_VERSION,
    attach_auth,
    signing_preimage,
    validate_auth,
    validate_scope,
)
from .origin import (  # noqa: E402
    LOCAL_ACTOR_KINDS,
    RECOGNIZED_ACTOR_KINDS,
    SIGNER_IDENTITY_RULES,
    is_local_origin,
    local_origin_prefixes,
    make_actor,
    origin_identity,
    parse_actor,
    should_suppress_echo,
)

__all__ = [name for name in globals() if not name.startswith("_")]
