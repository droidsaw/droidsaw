# detector-honeycomb-fp fixtures

Pinned input/expectation pairs for the trufflehog Honeycomb detector FP
suppressor + real-key anchor (`droidsaw/src/commands/honeycomb_fp.rs`).

Source: an Exodus Wallet audit produced a Critical Honeycomb credential
finding on the AOSP framework class identifier `HoneycombBitmapFactory`.
The Honeycomb detector substring-matches the literal word "Honeycomb"
inside any string, so the entire class FQN family
`android.graphics.drawable.HoneycombBitmapFactory` / `HoneycombCompat`
/ `HoneycombMR1*` etc. surfaces as Critical without a
content-shape gate.

## Files

- `documented_fps.ndjson` — 6 trufflehog NDJSON lines covering the
  AOSP class-name FP shape (`Honeycomb[A-Z][A-Za-z0-9_$]*`). After
  ingestion via `write_credentials_db`, all 6 should appear as Info
  severity findings with `id_tag = CREDENTIAL_HONEYCOMB_FP_ANDROID_CLASS`
  and `extra.fp_shape = "ANDROID_CLASS"`.

- `real_honeycomb_keys.ndjson` — 5 trufflehog NDJSON lines representing
  legitimate Honeycomb API keys: 2 classic 32-lowercase-hex keys + 3
  environment/ingest keys with the `hc[abc]i[ack]_` prefix. After
  ingestion, all 5 should emit at **Critical** with `id_tag =
  CREDENTIAL_HONEYCOMB`, `extra.anchor = "CLASSIC_HEX" | "INGEST_KEY"`,
  and NO `extra.fp_shape` tag — analyst signal must not be lost. The
  Critical re-promotion overrides sibling `#5`'s row-1a blanket Low
  downgrade for these documented anchors.

## Acceptance gates pinned by these fixtures

- Gate 1 (Exodus audit emits zero Critical Honeycomb findings on the
  AOSP class shapes): `documented_fps.ndjson`.
- Gate 2 (synthetic real-Honeycomb-key fixture still flags at Critical):
  `real_honeycomb_keys.ndjson`.
- Gate 3 (positive + negative cases): both files.

These fixtures are read by `tests/detector_honeycomb_fp.rs`.

## Why no source / golden files (vs the standard `<crate>/tests/fixtures/<lang>/<feature>/` pattern)

This stream's "language surface" is trufflehog NDJSON — a structured
JSON-lines format, not source code requiring a stdout golden. The
fixture is the NDJSON itself; the expected behavior is asserted by the
integration test against the audit-DB columns post-ingest.
