# AGENTS.md — agents-wire

Versioned wire contract for the Lolaplex op log. Pure Python; `cryptography` is the single runtime dependency for signed/E2E profiles. Consumed by `agents-store`, `agents-sync`, `agents-relay`, and `klanker`.

## Boundary

- Owns: contract schemas and validators, canonical JSON profile `oplog-canonical-json/1`, signing profile `oplog-sig-ed25519/1`, grant/dispatch/snapshot signed wire profiles, E2E key-wrap/op-encryption wire profiles, HLC/origin/actor grammar, scrub note vocabulary, seed attr manifest, and machine-readable conformance vectors.
- Never add: SQLite or storage, unrelated crypto library implementations, transport clients/servers, projections, or network daemons.
- `agents-keys` remains the host key CLI; this package defines wire cryptography profiles and uses `cryptography` primitives directly for verification/encryption.
- Implementation behavior belongs in consuming repos, not here.

## Versioning

- `SPEC_VERSION` is semantic versioning.
- Envelope `v` is the wire envelope major version: `v=1` datom ops, `v=2` typed events.
- Breaking wire changes require a new envelope major version plus a `CHANGELOG.md` entry.

## Commands

```bash
python -m pip install -e .[test]
python -m pytest -q
```

## Git

Base branch: `dev`. PRs target `dev`; never push directly to `dev` or `main`.
