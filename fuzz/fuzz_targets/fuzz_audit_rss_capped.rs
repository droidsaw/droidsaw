#![no_main]

//! RSS-capped audit-pipeline fuzz target.
//!
//! **Invariant 1 (panic-freedom):** feeding arbitrary bytes through
//! `CrossLayerContext::parse_with_splits` + `audit_light_with_mode` must
//! never panic. The full audit pipeline runs (parse + per-DEX taint with
//! CHA cache + per-method decompile via the rayon par_iter in
//! `commands/mod.rs:3845`) so this exercises the post-`51c0bb5` IR-drop
//! pattern, the post-`16e37d1` cache caps, and the post-`10aa36d`
//! truncation Finding emission.
//!
//! **Invariant 2 (OOM-freedom under cap):** with libFuzzer's
//! `-rss_limit_mb=2048` runtime flag, no iteration should drive RSS past
//! 2 GiB. The cache caps (`MAX_CHA_CACHE_ENTRIES`,
//! `MAX_BUILD_CACHE_ENTRIES`) and the explicit `drop(cfg)` / `drop(ssa)`
//! in `decompile_method` are the load-bearing structural bounds. Until
//! the pipeline-wide budget lands (`audit-pipeline-wide-memory-budget`),
//! the RSS limit is the OS-level floor.
//!
//! Recommended smoke run:
//!   cargo +nightly fuzz run fuzz_audit_rss_capped -- -rss_limit_mb=2048 -runs=10000
//!
//! Why this catches what other targets cannot:
//! - Existing parse/CFG/SSA fuzz targets cover their respective parsers
//!   in isolation. None of them exercise the full audit pipeline.
//! - Existing audit-determinism target exercises envelope canonicalization
//!   on synthetic findings — it does not feed adversarial APK bytes through
//!   the parser-to-emit chain.
//! - OOM kills are panic-by-OS; the deny-lint floor doesn't catch them.

use libfuzzer_sys::fuzz_target;

use droidsaw::commands;
use droidsaw::context::CrossLayerContext;
use droidsaw::semgrep::SemgrepArgs;

/// Minimum bytes to attempt parse. Below this, no valid APK / DEX / HBC
/// magic could fit + a header chunk, so we exit early to keep fuzz
/// iterations cheap.
const MIN_INPUT_BYTES: usize = 16;

/// Per-iteration parse-memory budget. Bounded by the workspace default
/// (4 GiB per parse) but tightened here so a single iteration that
/// exercises an adversarial input cannot exhaust the libFuzzer process
/// budget by parse alone.
const FUZZ_PARSE_BUDGET_BYTES: usize = 512 * 1024 * 1024;

fuzz_target!(|data: &[u8]| {
    if data.len() < MIN_INPUT_BYTES {
        return;
    }

    // Write the fuzz input to a temp file so `parse_with_splits` can
    // open it the same way the CLI does. tempfile cleans up on drop.
    let Ok(tmp) = tempfile::NamedTempFile::new() else {
        return;
    };
    if std::fs::write(tmp.path(), data).is_err() {
        return;
    }

    let mut budget = droidsaw_common::budget::ParseBudget {
        memory_bytes_remaining: FUZZ_PARSE_BUDGET_BYTES,
        steps_remaining: usize::MAX,
        deadline: None,
    };

    // Step 1: parse. Most fuzz inputs will fail magic-byte checks here
    // and exit cleanly. That's fine — the parse path is itself covered
    // by the per-crate fuzz targets; this target's value is in the
    // audit-pipeline composition after a successful parse.
    let Ok(ctx) = CrossLayerContext::parse_with_splits(
        tmp.path(),
        /* no_auto_splits */ true,
        Some(&mut budget),
    ) else {
        return;
    };

    // Step 2: audit_light. Runs the per-DEX taint analysis (CHA cache +
    // BuildCache) and per-method decompile (`decompile_method` with the
    // explicit `drop(cfg)` / `drop(ssa)`). audit_light excludes semgrep
    // and trufflehog — subprocess spawning is too heavy for fuzz.
    //
    // Any panic here is caught by libFuzzer and reported as a crash.
    // OOM is caught by the runtime `-rss_limit_mb=` flag (assertion
    // lives in the invocation, not the harness body).
    let _ = commands::audit_light_with_mode(
        &ctx,
        /* entropy_threshold */ 4.5,
        droidsaw_cli_contract::AuditMode::Basic,
    );
    let _ = SemgrepArgs::default(); // silence unused-import on rare release-builds

    // Drop ctx explicitly before tmp so any file handles close in the
    // right order on Windows-style platforms (Rust's drop order already
    // does this for stack values, but the explicit form documents intent).
    drop(ctx);
});
