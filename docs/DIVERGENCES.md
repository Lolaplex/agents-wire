# Divergences discovered while extracting the op-log contract

Pinned reading context: `klanker/docs/research/store-integration.md` Q6/§5.1 and the development checkouts of `agents-store`, `agents-sync`, `klanker`, and `agents-relay` inspected during the initial implementation wave. This file is contract archaeology plus adoption warnings; sections are individually marked **LANDED** (verified against live code, dated, with file:line proof) or **OPEN** (no adoption evidence found). Last audit: 2026-12-29 against `agents-relay/src/agents_relay/storeproj.py` and `klanker/src/klanker/msgsync.py`.

## Wire envelope validation — OPEN

Canonical behavior in this package is intentionally louder than `agents_sync.opdist.receive`:

1. **Unknown keys are refused.** Current `opdist` reads known fields and therefore ignores additional envelope keys. That is unsafe for signatures because unsigned mutable data can ride inside a signed outer object. Canonical v1/v2 envelopes contain exactly their contract keys.
2. **`added` is strict bool.** Current `opdist` coerces with `bool(d["added"])`, so strings such as `"false"` become true. The spec raises `EnvelopeError`.
3. **Nonempty HLCs are shape-checked at the envelope boundary.** Current `opdist` checks only `isinstance(hlc, str)` and lets store ingest produce `bad_hlc`. The spec refuses malformed nonempty HLCs before ingest. Empty string remains a legacy pre-v6 compatibility form unless `strict_hlc=True`.
4. **Empty non-scrub datom operations are refused.** `ops_since` already suppresses local non-scrub txs with zero shippable datoms. Scrub envelopes are the sole defined empty-datom operation because the tombstone is the payload.
5. **Scrub notes are parsed at the envelope boundary and scrub datoms must be empty.** Current store ingest ignores any datom rows carried on a first scrub delivery, which makes a nonempty payload meaningless but not loud. The spec refuses it.
6. **The v1 local `agent` field is not on the wire.** `agents-store` `ops_since` exposes `agent`, and records writes pass it locally, but `pack_ops` drops it. The spec preserves that current wire fact; signer/author identity must be designed separately rather than pretending `agent` already replicates.

These are validation divergences, not semantic ingest divergences. Valid current production traffic should still validate, except traffic already relying on truthy/falsy `added` coercion or unknown extension keys.

## HLC helper divergence — LANDED (verified 2026-12-29)

Both consuming copies now delegate to the canonical spec helpers; the relay `MAX(ord)` semantic bug is fixed at the source.

- `klanker/src/klanker/msgsync.py:38-39` imports `fresh_ord`/`next_seq` from `agents_wire.hlc`; `msgsync.py:200-210` (`_fresh_ord`) and `msgsync.py:128-133` (`next_seq`) are thin wrappers over them.
- `agents-relay/src/agents_relay/storeproj.py:673-684` — `_fresh_ord` delegates to `agents_wire.hlc.fresh_ord` and its docstring explicitly records the fixed Wave-1 divergence; `storeproj.py:663-671` — `_next_seq` delegates to `agents_wire.hlc.next_seq`.

Historical record of the original divergence (pre-adoption):

There were three copies/behaviors:

- `agents-store/src/agents_store/hlc.py` owns strict HLC shape, normalization, lexical ordering, counter overflow, and the 60-second drift clamp. It is correct and is ported as the contract.
- `klanker/src/klanker/msgsync.py::_fresh_ord` seeds from `MAX(ord) ... WHERE ord GLOB HLC_GLOB`. This is the correct existing helper semantics because legacy/non-HLC order keys must not inflate the seed.
- `agents-relay/src/agents_relay/storeproj.py::_fresh_ord` scans unfiltered `MAX(ord)`. This is divergent and wrong: any high-sorting malformed or legacy key can pin every later rewrite ord at that inflated millisecond. Relay should adopt the spec helper.

`next_seq` is textually equivalent in klanker and relay and is canonical as specified here.

One edge tightening: SQLite `HLC_GLOB` fixes the numeric widths but cannot fully validate the node alphabet. The spec helper scans descending `HLC_GLOB` candidates and uses the first strict `is_hlc` row. This preserves klanker's documented invariant even if a pathological high-sorting key matches the loose glob; the store itself should never mint such keys.

## Origin/actor grammar divergence — LANDED (klanker#327; adoption verified 2026-12-29)

Klanker defines local projection classes `proj/import/bind/notif/map/board/state` and exact per-node echo prefixes. Relay copies the helper functions and mints `relay@<node>:<session>` storeproj lifecycle tombstones. Initially the spec recognized `relay` as a deployed class but excluded it from `LOCAL_ACTOR_KINDS` because relay documented that those writes did not drain through the local-origin lane.

klanker#327 (klanker commit `ca3ff9d`) resolved the question at the source: `relay@` writes are local projections of the node that owns them, exactly like `proj@`, so `relay` is now a sanctioned member of `LOCAL_ACTOR_KINDS` and `RECOGNIZED_ACTOR_KINDS` is exactly the local tuple. Peers that still run pre-#327 copies drain relay tombstones through the same lane either way because echo suppression keys on exact per-node prefixes; the semantic change is only that a node no longer re-ships its own relay projections back into fan-out as foreign.

Adoption proof (2026-12-29): `klanker/src/klanker/msgsync.py:40-41` imports `LOCAL_ACTOR_KINDS` and `local_origin_prefixes` from `agents_wire.origin` (annotated klanker#324) and re-exports them at `msgsync.py:105` / `msgsync.py:112-113`, so klanker no longer carries its own copy of the grammar.

The durable dedupe identity is exactly `(origin_actor, origin_seq)`; `BoundedSeen` and echo filters are volatile transport optimizations, not semantic identity.

## Canonical serialization — spec addition (no divergence; consumer adoption OPEN)

No consuming repo previously had a canonical byte contract. The spec introduces `oplog-canonical-json/1`; there is therefore no implementation divergence to reconcile, but there is a compatibility caution: ordinary `json.dumps` output is not acceptable as a signing profile because key order, whitespace, Unicode escaping, and number rendering are not pinned to this exact byte profile.

Canonical v1 signing bytes sort datom rows by `(e,a,v,added)` but do **not** collapse rows. Collapse depends on store semantics and, for cardinality collapse, on attr registry state; a registry-neutral serialization layer must not pretend it can fully semantic-normalize an op.

## Signed-envelope profile `oplog-sig-ed25519/1` — spec addition (no divergence; consumer adoption OPEN)

The signing contract is now pinned in `signing.py`:

* `auth` is an optional exact-key object `{"v": 1, "signer": "did:key:z…", "sig": <86-char unpadded base64url Ed25519 signature>}`. Validators reject `auth: null`, missing keys, unknown keys, non-`did:key` signers, and wrong-length signatures at the envelope boundary. Unsigned v1/v2 envelopes remain valid — `auth` is additive and the required core key set is unchanged.
* The preimage is `<SIG_DOMAIN>
<scope>
` + `canonical_envelope_bytes(core)`, where scope is `ws:<id>` or `user:<id>` (`[A-Za-z0-9._-]{1,128}`). Canonical bytes cover exactly the 7 core contract keys, never `auth`; attaching or stripping a signature therefore never changes the preimage, so verification cannot be confused by signature-in-signature nesting.
* This package is stdlib-only and implements no Ed25519 cryptography. Key management and verification live in `agents-keys`; what is pinned here is the byte-exact contract every signer/verifier must reproduce.

## Keyed scrub note vocabulary `attr-hmac:v<gen>:` — spec addition (no divergence; consumer adoption OPEN)

Preparing klanker#316: value-scoped scrub tombstones can now be keyed — `attr-hmac:v<gen>:<attr>:<hmac-sha256 hex[:32]>` where the fingerprint is `HMAC_SHA256(key_gen_key, attr\x00value)[:32 hex]`. The attr name is inside the keyed input for cross-attr domain separation, `<gen>` is a positive integer key generation so receivers select the correct key version, and plaintext values never ride the envelope. The unkeyed `attr-hash:` form (sha256[:12], no key) remains valid for backwards compatibility; new redaction work should prefer the keyed form because an unkeyed sha256 of a low-entropy value is dictionary-attackable by any peer.

## Ack/resync semantics — OPEN

The current ack rule is confirmed: `klanker/wssync.py` sends `ack` only when a batch has zero refusals/errors. Any refusal withholds ack so the sender retains the cursor and redelivers; redelivery is the schema-skew healing path. The spec keeps this rule.

Current resync resets the peer cursor to zero. The research correctly notes this cannot solve a nonzero store compaction floor because zero is still below the floor. The spec validates the existing control shape for compatibility but documents it as incomplete until snapshot+floor ships as one coherent feature.

## Synced attr manifest — OPEN

`ensure_domains` data is extracted as data in `src/agents_wire/data/seed_manifest.json`, plus core attrs from `agents-store/src/agents_store/seed.sql`. Write classes in this seed are conservative initial labels (`unspecified` wherever authority was not already obvious) and require integrator review; they are schema metadata, not implemented authorization.

## Adoption notes for the integration wave

1. Adopt validators at the outermost receive boundary and catch `EnvelopeError` per frame if batch survival is desired. Do not mutate malformed frames into valid ones.
2. Adopt `canonical_envelope_bytes` only after the signing envelope is defined; signing must cover exactly the canonical object and must not re-serialize with ordinary `json.dumps`.
3. ~~Replace both klanker and relay `_fresh_ord`/`next_seq` copies with this module.~~ **LANDED 2026-12-29** — both repos now delegate to `agents_wire.hlc` (proof in the HLC section above); relay's unfiltered `MAX(ord)` bug is fixed.
4. Keep `ops_since` SQL filtering and in-memory echo filters aligned through one shared prefix tuple; do not treat `BoundedSeen` as durable dedupe.
5. Use the seeded manifest as a compatibility baseline, then review every `write_class: unspecified` before wiring authorization. The manifest is intentionally data-only.
6. Do not advance a store compaction floor until resync means snapshot+floor; cursor-zero resync is only a legacy full-history reset.
7. Plane ACL fixtures remain policy design work for the signed-frame wave. This package records plane and signer identity labels but does not pretend that membership checking is end-to-end authorization.
