# detector-square-fp fixtures

Trufflehog NDJSON inputs for the Square anchored-prefix FP suppressor.
Consumed by `tests/detector_square_fp.rs`.

| File | Detector rows | Square admitted | Square dropped | Other admitted |
|---|---|---|---|---|
| `positive.ndjson` | 4 | 4 | 0 | 0 |
| `negative_substring.ndjson` | 5 | 0 | 5 | 0 |
| `mixed.ndjson` | 5 | 1 | 2 | 2 |

`positive.ndjson` covers all four documented Square key shapes (production
access, production refresh, sandbox access, application ID). Each row
must survive ingestion and produce a `findings` row with
`source='trufflehog'`.

`negative_substring.ndjson` covers the motivating FP class — `sq0`
substring without a full anchored prefix, plus too-short/too-long body,
plus leading/trailing junk that breaks anchoring. Every row must be
silently dropped.

`mixed.ndjson` covers the regression case: Square FPs are filtered while
non-Square detectors (AWS, PrivateKey) pass through unchanged, alongside
one real Square key that survives. Verifies the filter is detector-keyed,
not blanket.
