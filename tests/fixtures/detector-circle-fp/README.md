# detector-circle-fp fixtures

Pinned input/expectation pairs for the trufflehog Circle detector FP
suppressor (`droidsaw/src/commands/credentials_fp.rs`).

Source: an Exodus Wallet audit produced 9 Critical Circle credential
findings, all FPs of two distinct shapes (Shape A: EIP-55 Ethereum
addresses; Shape B: ASN.1 DER ECDSA signature prefixes).

## Files

- `documented_fps.ndjson` — 9 trufflehog NDJSON lines covering both
  documented shapes plus 2 close-edge variants. After ingestion via
  `write_credentials_db`, all 9 should appear as Info-severity findings
  with `id_tag = CREDENTIAL_CIRCLE_FP_<SHAPE>` and `extra.fp_shape`
  populated.
- `real_circle_keys.ndjson` — 2 trufflehog NDJSON lines representing
  legitimate Circle Pay / CCTP API keys (`LIVE_API_KEY:` /
  `TEST_API_KEY:` form). After ingestion, both should remain Critical
  with no `extra.fp_shape` tag — analyst signal must not be lost.

## Acceptance gates pinned by these fixtures

- Gate 1 (Exodus audit emits zero Critical Circle findings on the 9
  documented FP shapes): `documented_fps.ndjson`.
- Gate 2 (synthetic real-Circle-key fixture still flags): `real_circle_keys.ndjson`.
- Gate 3 (positive + negative cases): both files.

These fixtures are read by `tests/detector_circle_fp.rs` for the
multi-line ingestion test (`multi_line_ndjson_partitions_correctly`).
The Rust integration test embeds the lines inline rather than reading
the file from disk so the fixture stays a documentation artifact +
ratchet anchor; the test code is self-contained.

## Why no source / golden files (vs the standard `<crate>/tests/fixtures/<lang>/<feature>/` pattern)

This stream's "language surface" is trufflehog NDJSON — a structured
JSON-lines format, not source code requiring a stdout golden. The
fixture is the NDJSON itself; the expected behavior is asserted by the
integration test against the audit-DB columns post-ingest.
