# Changelog

All notable changes to this project will be documented in this file.

The format is based on Keep a Changelog, and this project adheres to Semantic Versioning.

## [Unreleased]

### Added

- Initial versioned op-log contract package skeleton.
- v1 datom op, v2 typed-events, batch, ack, and resync validators.
- Canonical UTF-8 JSON serialization, canonical datom ordering, and golden byte/hash vectors.
- HLC contract, node normalization, drift clamp, `fresh_ord`, and `next_seq` helpers.
- Origin/actor grammar, actor classes, and echo-suppression helpers.
- Tx op vocabulary and scrub target note parsers/encoders.
- Synced-attribute manifest schema and seed manifest data extracted from klanker plus agents-store core attrs.
- Machine-readable conformance vectors and an executable vector runner, including optional validation against real `agents-store` ingest.
