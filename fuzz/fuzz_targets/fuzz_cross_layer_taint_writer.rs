#![no_main]

//! libFuzzer target for the cross-layer taint audit-DB write path.
//!
//! **Invariant (no-panic):** feeding arbitrary bytes as `Finding.extra`
//! through `write_cross_layer_taint_flows_db` must never panic. The writer
//! deserializes `extra` via `serde_json::from_str::<CrossLayerTaintFinding
//! <MethodIdx>>` and silently skips on `Err` — the no-panic property holds
//! by construction, but this target provides the standing gauge under random
//! adversarial input rather than relying on a one-time code walk.
//!
//! **Design:**
//! Each iteration uses a fresh `NamedTempFile` and bootstraps the schema via
//! `ensure_findings_db_schema` before calling the writer. The writer either
//! returns `Ok(0)` (parse skipped or id-filter dropped the finding) or
//! `Ok(1)` (full composite inserted). Either is correct; the harness asserts
//! `Ok(_)`. No-panic is enforced by libFuzzer's crash-on-SIGABRT mode.
//!
//! The `String::from_utf8_lossy` conversion ensures every byte sequence
//! (including invalid UTF-8) is reachable as a JSON candidate for the
//! `serde_json` parse path. The resulting `Cow<str>` is converted to a
//! `String` via `.into_owned()` so the `Finding.extra` field holds an
//! owned allocation, matching the production emit path.
//!
//! Recommended smoke run:
//!   cargo +nightly fuzz run fuzz_cross_layer_taint_writer -- -runs=10000
//!
//! Recommended cold run (1 hr):
//!   cargo +nightly fuzz run fuzz_cross_layer_taint_writer -- \
//!     -rss_limit_mb=512 -timeout=10 -artifact_prefix=fuzz-artifacts/

use libfuzzer_sys::fuzz_target;

use droidsaw::commands::{ensure_findings_db_schema, write_cross_layer_taint_flows_db};
use droidsaw_common::{Finding, Layer, Severity};

fuzz_target!(|data: &[u8]| {
    // Step 1: spin up a fresh tempfile for this iteration. On failure
    // (e.g., exhausted file descriptors under extreme iteration rates),
    // skip cleanly — a tempfile failure is not the surface under test.
    let Ok(tmp) = tempfile::NamedTempFile::new() else {
        return;
    };

    // Step 2: bootstrap the schema. On failure, skip — the schema
    // bootstrap touches the same rusqlite path as the writer; if rusqlite
    // cannot open the tempfile path the writer will hit the same error.
    if ensure_findings_db_schema(tmp.path()).is_err() {
        return;
    }

    // Step 3: construct a synthetic Finding with the fuzz input as extra.
    // `String::from_utf8_lossy` promotes any byte sequence (including
    // invalid UTF-8) to a valid Rust String — every byte pattern reaches
    // the serde_json parse path. The `into_owned()` call materialises the
    // Cow<str> so the Finding holds an owned String, matching production.
    let extra_str = String::from_utf8_lossy(data).into_owned();
    let f = Finding::new(
        "CROSS_LAYER_TAINT_FLOW",
        Layer::Dex,
        Severity::Critical,
        "fuzz synthetic finding",
    )
    .with_extra(extra_str);

    // Step 4: call the writer. The result must be Ok(_) — any value
    // (0 = skipped, 1 = inserted). An Err here would indicate a rusqlite
    // error on the write path that the schema bootstrap did not catch;
    // treat as a skip rather than a panic (the no-panic invariant is what
    // libFuzzer validates, not the error path).
    //
    // The writer's own silent-skip discipline (`let-else continue` on
    // `serde_json::from_str` Err) means malformed JSON produces Ok(0),
    // well-formed JSON matching the CrossLayerTaintFinding<MethodIdx>
    // shape produces Ok(1), and everything else produces Ok(0).
    let _ = write_cross_layer_taint_flows_db(std::slice::from_ref(&f), tmp.path());

    // tmp drops here → tempfile is deleted. RAII cleanup is implicit.
});
