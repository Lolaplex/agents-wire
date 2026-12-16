# agents-wire

`agents-wire` is the narrow, versioned contract seam for the Lolaplex op log. It is pure Python with one runtime dependency (`cryptography` for signature verification and E2E primitives) and intentionally contains **no SQLite implementation, no transport client/server, no projections, and no UI**.

The package makes explicit the wire rules that `agents-sync`, `agents-store`, `klanker`, and `agents-relay` previously encoded separately:

- v1 datom-op and v2 typed-event envelope validation;
- batch, ack, and resync frame semantics;
- deterministic UTF-8 canonical JSON for signing;
- canonical datom ordering inside an op;
- hybrid-logical-clock shape, normalization, drift clamp, `fresh_ord`, and `next_seq` helpers;
- origin/actor grammar and echo-suppression predicates;
- tx op and scrub-note vocabulary;
- synced-attribute manifest validation;
- signed workspace-grant, remote-dispatch, snapshot/floor, and inter-persona/inter-klanker A2A message/claim profiles;
- Ed25519/X25519 conversion, plane-key wrapping, and op payload E2E encryption profiles;
- machine-readable conformance/golden vectors.

## Spec and envelope versioning

`SPEC_VERSION` is the semantic version of this contract package. Envelope field `v` is the **wire envelope major version**, not the Python package version and not a store schema version:

- `v=1`: datom operation envelope;
- `v=2`: typed first-party events envelope (`op="events"`);
- batch framing is version `1` and may carry nested operation/event envelopes.

A change that alters parsing, validation, canonical bytes, ordering, identity, or ack semantics requires a spec minor/major entry in `CHANGELOG.md`; breaking wire behavior requires a new envelope major version.

## Install/test

```bash
python -m pip install -e .[test]
python -m pytest -q
```

The conformance test optionally imports the sibling development checkout of `agents-store` to prove the vectors against real ingest. The spec package itself never depends on `agents-store`.

## Boundary

Everything here is contract and data. Durable storage, peer-book persistence, transport/session pairing, projection implementations, and authorization enforcement belong to consuming packages.
