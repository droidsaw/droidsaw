# yara-hermes-bundle-fp fixtures

## Layout

The fixture pair for this stream is **synthesized at test time** from
the v94 HBC sample bundled by `droidsaw-bench`:

- Source bundle:
  `droidsaw-bench/vendor/py-src/hermes-dec/tests/version-94/sample.hbc`
  (34 string-table entries, well-formed; chosen for stable byte layout
  across worktrees and known string contents).

The synthesized APK shape lives entirely in
`droidsaw/tests/yara_hermes_bundle_fp.rs::synthesize_rn_apk_with_v94_bundle`:

```
rn-app.apk (synthesized via tempfile + ZipWriter)
├── resources.arsc                    (12 zero bytes — minimal_valid)
├── AndroidManifest.xml               (8-byte AXML header — minimal_valid)
└── assets/index.android.bundle       (full v94 sample.hbc, ~2256 bytes)
```

## Cross-boundary FP candidate (negative test)

The pattern `"AABo"` straddles string-table entries
`[4]="AAAAAAAA"` and `[5]="Bon-jour : "` of the v94 fixture — the last
two bytes of `[4]` (`AA`) plus the first two bytes of `[5]` (`Bo`) form
the substring. It appears in the raw HBC byte stream but in no single
string entry.

Without the guard: `Apk::yara_scan` reads the bundle as raw bytes and a regex
anchored on `AABo` flags a credential FP.

With the guard: `commands::yara` extracts each string-table entry via
`HbcFile::string_as_str(i)` and scans per-entry; the boundary substring
never lands inside a single scan window, so the FP is suppressed.

## Real-credential candidate (positive test)

The pattern `"Bon-jour"` lives entirely inside string-table entry
`[5]="Bon-jour : "`. A real OpenAI / Mailgun / Telegram credential
shipped inside one Hermes string would have this same shape. With the guard
must still flag it under the per-string scan path (target
`hermes-string:assets/index.android.bundle:5`).

## Why no static fixture artefact

Hermes bundles are version-tagged, structurally-validated binaries — a
hand-rolled minimal HBC fixture would either (a) duplicate the
`droidsaw-bench/vendor/...` corpus, or (b) require a bespoke synth
helper in `droidsaw-hermes` that doesn't exist for v1. Re-using the
bench-vendored sample keeps the fixture fully reproducible without
adding new bundle-synthesis surface to either crate.
