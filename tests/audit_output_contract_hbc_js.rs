//! Audit-output contract golden: `AuditFormat::HbcJs`.
//!
//! Spawns the real `droidsaw` CLI with `decompile --all --js <hbc>` and
//! asserts the HbcJs contract:
//!
//! 1. Exit code 0.
//! 2. **Stdout** is non-empty concatenated JS. NO sentinel in stdout —
//!    per `AuditFormat::terminator_channel(HbcJs) == Channel::Stderr`,
//!    HbcJs payload is pure JS and the sentinel rides stderr.
//! 3. **Stderr** ends with `droidsaw: DROIDSAW_HBC_JS_END\n` — the
//!    full-line sentinel produced by `eprintln!("droidsaw: {token}")`
//!    at end of clean run. `ends_with` on stderr is the bench gate.
//! 4. Stdout is valid UTF-8 (JS source).
//! 5. `// ===function <fid> (<name>)===` delimiters appear (one per
//!    emitted function).
//!
//! # Spoof-resistance rationale
//!
//! The sentinel's progress-prefix `droidsaw: ` can only be produced by
//! the top binary's own `eprintln!` / `progress!` calls — payload bytes
//! from adversarial HBC inputs never reach stderr prefixed that way.
//! An attacker whose HBC decompiles to JS containing `DROIDSAW_HBC_JS_END`
//! lands those bytes on STDOUT, which bench never checks for the sentinel.
//!
//! Fixture: `droidsaw-bench/vendor/py-src/hermes-dec/tests/version-94/sample.hbc`.

use std::path::PathBuf;
use std::process::Command;

use droidsaw_cli_contract::{AuditFormat, Channel};

fn sample_hbc_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("worktree has parent")
        .join("droidsaw-bench/vendor/py-src/hermes-dec/tests/version-94/sample.hbc")
}

fn droidsaw_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_droidsaw"))
}

#[test]
fn hbc_js_contract_holds() {
    let fixture = sample_hbc_path();
    assert!(fixture.exists(), "fixture missing: {}", fixture.display());

    let output = Command::new(droidsaw_bin())
        .arg("decompile")
        .arg("--all")
        .arg("--js")
        .arg(&fixture)
        .output()
        .expect("spawn droidsaw binary");

    assert!(
        output.status.success(),
        "exit code non-zero; stderr: {}",
        String::from_utf8_lossy(&output.stderr),
    );

    // Contract invariant: HbcJs rides stderr, not stdout.
    assert_eq!(AuditFormat::HbcJs.terminator_channel(), Channel::Stderr);

    let sentinel = AuditFormat::HbcJs.stdout_terminator_sentinel();
    assert_eq!(sentinel, "droidsaw: DROIDSAW_HBC_JS_END\n");

    let stderr = std::str::from_utf8(&output.stderr).expect("stderr is UTF-8");
    assert!(
        stderr.ends_with(sentinel),
        "stderr must end with HbcJs sentinel {sentinel:?}; got tail: {:?}",
        &stderr[stderr.len().saturating_sub(80)..],
    );

    let stdout = std::str::from_utf8(&output.stdout).expect("stdout is UTF-8 JS");
    assert!(!stdout.is_empty(), "stdout must carry JS payload");

    // Stdout MUST NOT end with the sentinel (contract pins it to stderr).
    assert!(
        !stdout.ends_with(sentinel),
        "stdout must not carry the sentinel for HbcJs; got tail: {:?}",
        &stdout[stdout.len().saturating_sub(80)..],
    );

    // Per-function delimiters appear.
    let delim_count = stdout.matches("// ===function ").count();
    assert!(
        delim_count >= 2,
        "sample.hbc fixture expected at least 2 function delimiters in JS emit; got {delim_count}",
    );
}

#[test]
fn hbc_js_spoof_byte_in_stdout_is_not_sentinel_hit() {
    // Even if a subprocess's stdout happened to end with bytes that
    // LOOK like the sentinel (e.g. an adversarial HBC whose decompile
    // contained a string literal `"droidsaw: DROIDSAW_HBC_JS_END\n"`
    // at end-of-emit), bench's HbcJs gate runs against stderr, not
    // stdout, so the stdout shape cannot false-positive the check.
    //
    // The empirical end-to-end golden lives at
    // `spoof_fixture_does_not_false_positive_stderr_gate` below; this
    // test asserts the underlying dispatch invariant at the type level
    // for every variant.
    assert_eq!(AuditFormat::HbcJs.terminator_channel(), Channel::Stderr);
    assert_eq!(AuditFormat::HbcJson.terminator_channel(), Channel::Stdout);
    assert_eq!(AuditFormat::DexSummary.terminator_channel(), Channel::Stdout);
    assert_eq!(AuditFormat::ApkSummary.terminator_channel(), Channel::Stdout);
}

fn spoof_fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/adversarial/hbc_js_sentinel_spoof.hbc")
}

#[test]
fn spoof_fixture_does_not_false_positive_stderr_gate() {
    // Empirical proof of HbcJs spoof-resistance: fixture's tagged-template
    // raw chunk decompiles to backtick-quoted JS containing the literal
    // sentinel bytes (incl. byte 0x0A) inline on stdout. Bench's HbcJs
    // gate dispatches to stderr, so those stdout bytes cannot false-
    // positive the `ends_with(sentinel)` check on stderr_tail.
    //
    // The fixture is laid out so `spoof` is the last emitted function;
    // its tail bytes are `;\n}\n` (return + close-brace), so the raw
    // sentinel sequence sits mid-stream rather than at-tail. If a future
    // Hermes-fixture / function-ordering change reorders so the spoof's
    // tagged-template raw chunk ends stdout, the `!ends_with` assertion
    // below will fire and the fixture needs redesign.
    let fixture = spoof_fixture_path();
    assert!(fixture.exists(), "fixture missing: {}", fixture.display());

    let output = Command::new(droidsaw_bin())
        .arg("decompile").arg("--all").arg("--js").arg(&fixture)
        .output().expect("spawn droidsaw binary");
    assert!(output.status.success(), "exit non-zero");

    let sentinel = AuditFormat::HbcJs.stdout_terminator_sentinel().as_bytes();

    assert!(
        output.stdout.windows(sentinel.len()).any(|w| w == sentinel),
        "spoof failed to plant sentinel bytes inline on stdout (fold may have changed)",
    );
    assert!(
        !output.stdout.ends_with(sentinel),
        "stdout unexpectedly ends with sentinel — fixture would need redesign",
    );
    assert!(
        output.stderr.ends_with(sentinel),
        "stderr must end with HbcJs sentinel; tail: {:?}",
        &output.stderr[output.stderr.len().saturating_sub(80)..],
    );
    assert_eq!(AuditFormat::HbcJs.terminator_channel(), Channel::Stderr);
}

#[test]
fn spoof_fixture_hbc_json_escapes_newlines() {
    // Cross-variant guard: same adversarial HBC under HbcJson dispatch.
    // HbcJson emit serializes through serde_json which escapes 0x0A → `\n`,
    // so the raw sentinel byte sequence cannot materialize on stdout.
    let fixture = spoof_fixture_path();
    assert!(fixture.exists(), "fixture missing: {}", fixture.display());

    let output = Command::new(droidsaw_bin())
        .arg("decompile").arg("--all").arg(&fixture)
        .output().expect("spawn droidsaw binary");
    assert!(output.status.success(), "exit non-zero");

    let hbc_js_raw = AuditFormat::HbcJs.stdout_terminator_sentinel().as_bytes();
    assert!(
        !output.stdout.windows(hbc_js_raw.len()).any(|w| w == hbc_js_raw),
        "HbcJson stdout unexpectedly contains raw HbcJs sentinel bytes",
    );
    let hbc_json_sentinel = AuditFormat::HbcJson.stdout_terminator_sentinel().as_bytes();
    assert!(
        output.stdout.ends_with(hbc_json_sentinel),
        "stdout must end with HbcJson sentinel; tail: {:?}",
        &output.stdout[output.stdout.len().saturating_sub(80)..],
    );
}
