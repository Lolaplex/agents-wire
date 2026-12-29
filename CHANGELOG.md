# Changelog

All notable changes to this project will be documented in this file.

The format is based on Keep a Changelog, and this project adheres to Semantic Versioning.

## [Unreleased]

### Added
- Added signed workspace control-frame helper `agents_wire.control` (`ws-control-ed25519/1`, `build_control_auth`, fail-closed `verify_control_auth`).

- Seed manifest resynced for OWN-1 uid-authoritative ownership/sync domains (klanker#397): 42 new attrs across `user_device:*`, `user_ws:*`, `ws_member:*`, `user_specialist:*`, `chat_session:*`, and `chat_msg:*` — 195 attrs total. User-plane device/workspace grant rows are `owner-lifecycle`; personal specialists and private continuum chat rows are `user-private`; workspace membership rows are workspace-plane `owner-lifecycle`. Extraction coverage now checks exact domain schemas plus plane/write-class contracts.

- Seed manifest resynced for the unified needs-you queue and per-mission outcome budgets (klanker#396, MISSION-2): `needs_you:meta` plus `mission:budget` as execution-control attrs — 153 attrs total; extraction test now covers `NEEDS_YOU_ATTRS`.

- Seed manifest resynced with the canonical agents-store domain registry for the mission project layer (klanker#390, MISSION-1): 5 new `mission:*` collaborative-document attrs (`mission:meta`, `mission:summary`, `mission:participant`, `mission:milestone`, `mission:link`) — 151 attrs total; extraction test now covers `MISSION_ATTRS`.

- Cross-klanker federation wire profiles: signed agent cards (`a2a-card/1`), scoped federation grants (`fed-grant-ed25519/1`), and encrypt-then-sign message envelopes (`e2e-a2a/1`) using ephemeral/static X25519 plus AES-256-GCM so relays only handle opaque ciphertext. Verification fails closed for schema, signature, expiry, scope, sender/recipient binding, key agreement, tampering, and clock-skew violations.
- Seed manifest resynced with the canonical agents-store domain registry for `a2a_claim:error`; the extraction provenance test now follows klanker's compatibility re-export instead of requiring duplicate inline registry assignments.
- Signed inter-persona/inter-klanker A2A wire profiles `a2a-msg-ed25519/1` and `a2a-claim-ed25519/1`: canonical Ed25519 envelopes with strict schema, payload digest/size ceiling, expiry/skew checks, trusted signer binding, hop/lineage cycle guards, monotonic transition budgets, deterministic lease-claim tie-breaking, and golden conformance vectors.

## [0.2.0] - 2026-12-14

### Added

- Signed workspace grant profile `ws-grant-ed25519/1`: owner-issued DID grants with wildcard or subject binding, role, expiry, unique `jti`, optional `min_ord`, and fail-closed verification for schema, time skew, workspace, subject, issuer trust, revocation, role, and Ed25519 signature (`klanker#246`/`#333`).
- Signed remote dispatch profile `dispatch-ed25519/1`: turn/query/lease envelopes binding caller DID, target device, workspace, session, action, expiry, replay nonce, and canonical payload SHA-256 (`klanker#247`).
- Signed snapshot/floor profile `snapshot-ed25519/1`: deterministic canonical datom state digest plus signed plane, plane id, floor/head ordinals, count, origin host, and signer DID (`klanker#344`).
- End-to-end op-log encryption helpers: pure-Python Edwards25519-to-X25519 conversion with invalid/identity/low-order point refusal, per-recipient plane-key wrapping (`e2e-keywrap/1`, ephemeral X25519 + HKDF-SHA256 + AES-256-GCM), and plane/ordinal/signer/key-generation-bound op payload encryption (`e2e-op/1`) (`klanker#250`).
- Seed manifest resynced to klanker dev (`klanker#339`/`#340`): 7 new attrs (5 `fleet_key:*` owner-lifecycle for hub-published fleet pubkey directory, 2 `user_key:*` user-private for user-plane signer pinning) — 135 attrs total; local checkout resync adds `notif:scope` — 136 attrs total.

### Changed

- `cryptography` is now an explicit runtime dependency for Ed25519 verification, X25519 key agreement, HKDF, and AES-GCM. No PyNaCl dependency is introduced.

## [0.1.0] - 2026-12-14

### Changed

- Renamed repository and Python package from `agents-oplog-spec` (`agents_oplog_spec`) to `agents-wire` (`agents_wire`) to match the Lolaplex `agents-<noun>` suite naming convention and cover future signed wire protocols (D5 grants, snapshots). Exported `WireError` with `OplogSpecError` alias.

### Added

- CI workflow with fast `dev` checks, full release-matrix validation for PRs targeting `main`, and root `AGENTS.md` documenting the contract scope, versioning rules, and verification commands.
- Seed manifest resynced to klanker dev: 11 new attrs (7 `sched_run:*` execution-control for klanker#317 one-shot firing results, 4 `signer_rev:*` owner-lifecycle for klanker#332 DID-D4 revocation) — 128 attrs total; extraction test now covers `SCHED_RUN_ATTRS`/`SIGNER_REV_ATTRS`.
- Signed-envelope contract profile `oplog-sig-ed25519/1` (`signing.py`): exact-key `auth` object validation (`did:key:z` signer, 64-byte unpadded-base64url Ed25519 signature), `ws:`/`user:` scope grammar, domain-separated signing preimage over the canonical core bytes (auth never enters the preimage), and `attach_auth`; v1/v2 envelope validators accept the optional `auth` key strictly while remaining backwards-compatible with unsigned envelopes. Golden preimage vectors cover ws v1, user v1, scrub v1, and v2 events.
- Keyed scrub note vocabulary `attr-hmac:v<gen>:<attr>:<hex32>` preparing klanker#316: `keyed_value_fingerprint` (HMAC-SHA256[:32 hex] with cross-attr domain separation), `encode_attr_hmac_scrub`, `parse_scrub_note` returning `ScrubTarget(kind="attr_hmac", key_gen=gen)`; unkeyed `attr-hash`/`attr`/`entity` parsing unchanged.
- Initial versioned op-log contract package skeleton.
- v1 datom op, v2 typed-events, batch, ack, and resync validators.
- Canonical UTF-8 JSON serialization, canonical datom ordering, and golden byte/hash vectors.
- HLC contract, node normalization, drift clamp, `fresh_ord`, and `next_seq` helpers.
- Origin/actor grammar, actor classes, and echo-suppression helpers.
- Tx op vocabulary and scrub target note parsers/encoders.
- Synced-attribute manifest schema and seed manifest data extracted from klanker plus agents-store core attrs.
- Machine-readable conformance vectors and an executable vector runner, including optional validation against real `agents-store` ingest.

### Changed

- `LOCAL_ACTOR_KINDS` now includes `relay` and `RECOGNIZED_ACTOR_KINDS` is exactly the local tuple, matching the landed klanker#327 fix (klanker commit `ca3ff9d`): relay storeproj lifecycle tombstones are local projections of their owning node.
- `data/seed_manifest.json` resynchronized with the klanker checkout: added `artifact:host`, `artifact:deleted` (klanker#293), `msg:memory_context`, and `session:memory_context` (klanker#320) — 101 klanker attrs, 117 total.
