//! Cooperative-cancellation regression tests for MCP concurrency
//! refinement.
//!
//! Acceptance gate: a long-running audit subprocess receives SIGTERM
//! within ~1 s of the cooperative-cancellation signal firing. The
//! mechanism: `audit` handler spawns a watcher task that
//! sets an `Arc<AtomicBool>` abort flag when `CancellationToken::cancelled()`
//! resolves; `run_with_timeout` polls the flag on its 250 ms tick and
//! sends SIGTERM the moment it observes `true`.
//!
//! This test exercises the `run_with_timeout` half of that mechanism
//! directly: spawn a subprocess that sleeps for 60 s, fire the abort
//! flag on a separate thread after a short delay, and assert that
//! `run_with_timeout` returns the `Aborted` error within 1.0 s of the
//! flag set. The full audit-handler integration path is exercised by
//! the existing `mcp_concurrency_cap` test plus the unit-level abort
//! plumbing covered here.

#![cfg(feature = "mcp")]

use std::ffi::OsString;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use droidsaw::mcp::subprocess::{
    McpSubprocessError, new_abort_flag, run_with_timeout,
};

#[test]
fn abort_flag_kills_subprocess_within_one_second() {
    // 60 s sleep — far longer than the 1 s SLO we're asserting. The
    // subprocess timeout is set generously (30 s) so it can't be the
    // gate; the abort flag must fire first.
    let argv: Vec<OsString> = vec!["60".into()];
    let abort = new_abort_flag();

    let abort_setter = Arc::clone(&abort);
    let _setter = std::thread::spawn(move || {
        // Give the subprocess a head start so it's mid-sleep when the
        // abort fires (avoids racing with the spawn-and-fork phase).
        std::thread::sleep(Duration::from_millis(300));
        abort_setter.store(true, Ordering::Relaxed);
    });

    let start = Instant::now();
    let result = run_with_timeout(
        "sleep",
        &argv,
        "test-sleep",
        30, // generous timeout — must NOT be the gate that fires
        Some(&abort),
    );
    let elapsed = start.elapsed();

    match result {
        Err(McpSubprocessError::Aborted { tool }) => {
            assert_eq!(tool, "test-sleep");
        }
        Err(other) => panic!("expected Aborted, got {other:?}"),
        Ok(out) => panic!("expected Aborted, got Ok({out:?})"),
    }

    // SLO: SIGTERM lands within 1 s of the flag set. The flag was set
    // ~300 ms in; the poll tick is 250 ms; the kill grace adds up to
    // 5 s but the `sleep` subprocess honours SIGTERM immediately so
    // total wall-clock should be well under 1 s end-to-end.
    assert!(
        elapsed < Duration::from_millis(1500),
        "abort took too long: {elapsed:?} (SLO: ~1 s; tolerated up to 1.5 s for CI noise)"
    );
}

#[test]
fn unset_abort_flag_does_not_disturb_subprocess() {
    // A subprocess that exits quickly on its own must complete normally
    // when the abort flag stays unset — proves the new check is purely
    // additive and does not introduce a false-positive kill.
    let abort = AtomicBool::new(false);
    let argv: Vec<OsString> = vec!["0.1".into()];

    let result = run_with_timeout(
        "sleep",
        &argv,
        "test-sleep-short",
        30,
        Some(&abort),
    );

    let out = result.expect("short sleep must complete normally with un-fired abort");
    assert!(out.status.success(), "exit status: {:?}", out.status);
}

#[test]
fn none_abort_preserves_pre_refactor_behavior() {
    // Calling `run_with_timeout` with `abort: None` must behave
    // identically to the pre-refactor signature — proves no caller
    // that opts out of cooperative cancellation pays for it.
    let argv: Vec<OsString> = vec!["0.1".into()];

    let result = run_with_timeout("sleep", &argv, "test-sleep-none", 30, None);
    let out = result.expect("short sleep with None abort must complete normally");
    assert!(out.status.success(), "exit status: {:?}", out.status);
}
