# AGENTS.md — agents-oplog-spec

Versioned wire contract for the Lolaplex op log. Pure Python standard library, zero runtime dependencies. Consumed by `agents-store`, `agents-sync`, `agents-relay`, and `klanker`.

## Boundary

- Owns: contract schemas and validators, canonical JSON profile `oplog-canonical-json/1`, signing profile `oplog-sig-ed25519/1`, HLC/origin/actor grammar, scrub note vocabulary, seed attr manifest, and machine-readable conformance vectors.
- Never add: SQLite or storage, crypto library implementations, transport clients/servers, projections, or network daemons.
- Ed25519 implementation lives in `agents-keys`; this package defines only the signature wire profile.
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
