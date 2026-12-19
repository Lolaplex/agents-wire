"""Versioned Lolaplex op-log wire contract."""
from __future__ import annotations

SPEC_VERSION = "0.2.0"
WIRE_DATOM_ENVELOPE_VERSION = 1
WIRE_EVENTS_ENVELOPE_VERSION = 2
WIRE_BATCH_VERSION = 1

from .a2a import (  # noqa: E402
    A2A_CLAIM_DOMAIN,
    A2A_CLAIM_PROFILE,
    A2A_DEFAULT_MAX_HOPS,
    A2A_KINDS,
    A2A_MAX_HOPS_CEILING,
    A2A_MAX_LEASE_SEC,
    A2A_MAX_PAYLOAD_BYTES,
    A2A_MSG_DOMAIN,
    A2A_MSG_PROFILE,
    A2AExpiryError,
    A2ALoopGuardError,
    A2APayloadLimitError,
    A2ASignatureError,
    A2AWireError,
    claim_winner,
    sign_a2a_claim,
    sign_a2a_message,
    validate_a2a_transition,
    verify_a2a_claim,
    verify_a2a_message,
)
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
from .crypto import (  # noqa: E402
    KEYWRAP_SCHEMA,
    OP_E2E_SCHEMA,
    decrypt_op_payload,
    ed25519_pub_to_x25519,
    ed25519_seed_to_x25519,
    encrypt_op_payload,
    generate_plane_key,
    unwrap_plane_key,
    wrap_plane_key,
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
    CryptoError,
    DispatchError,
    EnvelopeError,
    FederationError,
    GrantError,
    HlcError,
    ManifestError,
    OplogSpecError,
    SnapshotError,
    WireError,
)
from .federation import (  # noqa: E402
    A2A_E2E_DOMAIN,
    A2A_E2E_SCHEMA,
    AGENT_CARD_DOMAIN,
    AGENT_CARD_SCHEMA,
    FEDERATION_GRANT_DOMAIN,
    FEDERATION_GRANT_SCHEMA,
    FederationCryptoError,
    FederationExpiryError,
    FederationRecipientError,
    FederationSchemaError,
    FederationScopeError,
    FederationSignatureError,
    VerifiedAgentCard,
    VerifiedGrant,
    build_agent_card,
    open_a2a_envelope,
    seal_a2a_envelope,
    sign_agent_card,
    sign_federation_grant,
    verify_agent_card,
    verify_federation_grant,
)
from .grants import (  # noqa: E402
    DISPATCH_ACTIONS,
    DISPATCH_DOMAIN,
    DISPATCH_SCHEMA,
    GRANT_DOMAIN,
    GRANT_ROLES,
    GRANT_SCHEMA,
    payload_digest,
    sign_dispatch,
    sign_ws_grant,
    verify_dispatch,
    verify_ws_grant,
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
from .snapshot import (  # noqa: E402
    SNAPSHOT_DOMAIN,
    SNAPSHOT_SCHEMA,
    build_snapshot_envelope,
    compute_datoms_digest,
    verify_snapshot,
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
