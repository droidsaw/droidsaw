//! Audit-output contract golden: `AuditFormat::HbcJson`.
//!
//! Spawns the real `droidsaw` CLI on a small HBC fixture and asserts
//! the stdout + stderr + exit contract:
//!
//! 1. Exit code 0.
//! 2. `stdout.ends_with(HbcJson::stdout_terminator_sentinel())` — the
//!    sentinel closes the partial-output mmap race (a truncated
//!    stream is indistinguishable from a successful one without an
//!    explicit end-of-stream signal).
//! 3. Strip the trailing sentinel; remainder parses as strict JSON with
//!    shape `{functions: [...], _meta: {count, truncated, hint, related}}`.
//! 4. Stderr carries only `droidsaw: ` progress lines, no payload bytes.
//!
//! Fixture: `droidsaw-bench/vendor/py-src/hermes-dec/tests/version-94/sample.hbc`
//! (~2 KiB, bench-vendored, stable across worktrees).

#![allow(
    clippy::cast_possible_truncation,
    reason = "PROOF: test harness uses small bounded values (literal sizes, fixture-driven indices); usize↔u32/u64 conversions are lossless on every supported target for these inputs."
)]

use std::path::PathBuf;
use std::process::Command;

use droidsaw_cli_contract::AuditFormat;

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
fn hbc_json_contract_holds() {
    let fixture = sample_hbc_path();
    assert!(fixture.exists(), "fixture missing: {}", fixture.display());

    let output = Command::new(droidsaw_bin())
        .arg("decompile")
        .arg("--all")
        .arg(&fixture)
        .output()
        .expect("spawn droidsaw binary");

    assert!(
        output.status.success(),
        "exit code non-zero; stderr: {}",
        String::from_utf8_lossy(&output.stderr),
    );

    let stdout = std::str::from_utf8(&output.stdout).expect("stdout is UTF-8");
    let sentinel = AuditFormat::HbcJson.stdout_terminator_sentinel();

    assert!(
        stdout.ends_with(sentinel),
        "stdout must end with HbcJson sentinel {sentinel:?}; got tail: {:?}",
        &stdout[stdout.len().saturating_sub(80)..],
    );

    let payload = stdout.strip_suffix(sentinel).expect("sentinel just asserted");

    let doc: serde_json::Value = serde_json::from_str(payload)
        .expect("payload minus sentinel must parse as strict JSON");

    let functions = doc.get("functions").and_then(|v| v.as_array())
        .expect("doc has `functions` array");
    // sample.hbc ships 3 non-empty functions (`global` + two user functions);
    // pin a floor so a future re-vendoring of the fixture to a trivially-empty
    // HBC can't silently flip this assertion into a tautology.
    assert!(
        functions.len() >= 2,
        "sample.hbc fixture expected at least 2 non-empty functions; got {}",
        functions.len(),
    );
    for f in functions {
        assert_eq!(f.get("layer").and_then(|v| v.as_str()), Some("hbc"));
        assert!(f.get("function_id").and_then(|v| v.as_u64()).is_some());
        assert!(f.get("name").is_some());
        assert!(f.get("source").and_then(|v| v.as_str()).is_some());
    }

    let meta = doc.get("_meta").expect("doc has `_meta`");
    let count = meta.get("count").and_then(|v| v.as_u64())
        .expect("_meta.count is integer");
    assert_eq!(count as usize, functions.len(), "_meta.count matches functions length");
    assert_eq!(meta.get("truncated").and_then(|v| v.as_bool()), Some(false));

    let stderr = std::str::from_utf8(&output.stderr).expect("stderr is UTF-8");
    for line in stderr.lines() {
        assert!(
            line.is_empty() || line.starts_with("droidsaw: "),
            "stderr must only carry `droidsaw: ` progress lines; got: {line:?}",
        );
    }
}

#[test]
fn hbc_json_sentinel_is_unique_and_unambiguous() {
    let sentinel = AuditFormat::HbcJson.stdout_terminator_sentinel();
    // Trailing newline + `/* ... */` block comment — parser-hostile to
    // strict JSON (which would reject the `/*`) but safe as stdout tail
    // because the payload JSON never contains `/*` at that position.
    assert!(sentinel.contains("DROIDSAW_HBC_JSON_END"));
    assert!(sentinel.starts_with('\n'));
    assert!(sentinel.ends_with('\n'));
}
