//! Acceptance-gate coverage for `droidsaw-scan-semgrep-persist`.
//!
//! Three integration cases:
//!
//! 1. **Backward-compat (default)**: `scan semgrep <apk>` with no
//!    `--persist` flag returns the prior extract-only JSON envelope —
//!    `output_dir` + `command` hint, no `db_path`, no `semgrep_scan`
//!    object. Consumers parsing the `command` string keep working.
//!
//! 2. **Clap surface**: `scan semgrep --help` lists `--persist` and
//!    `--db <PATH>` so operators can discover the new flags.
//!
//! 3. **End-to-end persist (semgrep-binary-gated)**: `scan semgrep
//!    --persist --db <tmp>` on a known APK produces a SQLite DB with
//!    the `findings` table and the `semgrep_hits` view. When the
//!    `semgrep` binary is on PATH the run lands ≥1 hit; when it isn't
//!    we still verify the DB + schema exist (the helper short-circuits
//!    to `{"ran": false, "command": "..."}` and never reaches the
//!    INSERT path, so the schema-creation half of the helper IS NOT
//!    exercised in that branch — case (3) is skipped with a clear
//!    message and case (2) covers the surface). Case (3)'s ≥1-hit
//!    requirement requires the semgrep binary, so it skips explicitly
//!    when absent rather than soft-passing.

use std::path::PathBuf;
use std::process::Command;

fn droidsaw_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_droidsaw"))
}

/// Small APK already in-tree under `droidsaw-bench/probe/` — keeps the
/// integration test self-contained (no external corpus
/// dependency). The probe APK is a React Native crosstaint sample, ~17
/// MB, with both DEX and Hermes layers — so the semgrep extraction
/// step writes both `dex/` and `hermes/` subdirs.
fn probe_apk() -> PathBuf {
    // CARGO_MANIFEST_DIR points at the crate root — `droidsaw/` —
    // siblinged with `droidsaw-bench/`.
    let crate_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = crate_root.parent().expect("crate has a parent dir");
    workspace_root
        .join("droidsaw-bench")
        .join("probe")
        .join("crosstaint_rn.apk")
}

fn semgrep_on_path() -> bool {
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).any(|d| d.join("semgrep").is_file()))
        .unwrap_or(false)
}

fn run_scan_semgrep(extra: &[&str]) -> std::process::Output {
    let apk = probe_apk();
    assert!(
        apk.exists(),
        "probe APK missing at {} — integration tests require droidsaw-bench/probe/crosstaint_rn.apk",
        apk.display()
    );
    let mut cmd = Command::new(droidsaw_bin());
    cmd.arg("scan").arg("semgrep").arg(&apk);
    for a in extra {
        cmd.arg(a);
    }
    cmd.output().expect("droidsaw binary spawnable")
}

#[test]
fn case_1_default_extract_only_backward_compat() {
    // Use a unique --output dir so parallel test runs don't collide.
    let out_dir = std::env::temp_dir().join(format!(
        "scan-semgrep-persist-bc-{}",
        std::process::id()
    ));
    let out_dir_str = out_dir.display().to_string();
    let out = run_scan_semgrep(&["--output", &out_dir_str]);
    assert!(
        out.status.success(),
        "scan semgrep (no --persist) must succeed; got {:?}, stderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr),
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("stdout is JSON");

    // Backward-compat: prior shape — output_dir + command hint, no db_path.
    assert!(
        v.get("output_dir").is_some(),
        "default extract-only must include output_dir; got: {v}"
    );
    assert!(
        v.get("command").is_some(),
        "default extract-only must include command hint; got: {v}"
    );
    assert!(
        v.get("db_path").is_none(),
        "default extract-only must NOT include db_path (would surprise scripts); got: {v}"
    );
    assert!(
        v.get("semgrep_scan").is_none(),
        "default extract-only must NOT include semgrep_scan (no subprocess ran); got: {v}"
    );

    // Cleanup.
    let _ = std::fs::remove_dir_all(&out_dir);
}

#[test]
fn case_2_help_documents_persist_and_db_flags() {
    let out = Command::new(droidsaw_bin())
        .args(["scan", "semgrep", "--help"])
        .output()
        .expect("droidsaw binary spawnable");
    assert!(out.status.success(), "scan semgrep --help must exit 0");
    let h = String::from_utf8_lossy(&out.stdout);
    assert!(
        h.contains("--persist"),
        "scan semgrep --help must list --persist; got:\n{h}"
    );
    assert!(
        h.contains("--db"),
        "scan semgrep --help must list --db; got:\n{h}"
    );
}

#[test]
fn case_3_persist_writes_db_with_semgrep_hits_view() {
    if !semgrep_on_path() {
        eprintln!(
            "SKIP scan_semgrep_persist::case_3 — semgrep binary not on PATH; \
the ≥1 hit requirement needs the subprocess. Install semgrep to exercise this case."
        );
        return;
    }

    let stamp = std::process::id();
    let out_dir = std::env::temp_dir().join(format!("scan-semgrep-persist-out-{stamp}"));
    let db_path = std::env::temp_dir().join(format!("scan-semgrep-persist-{stamp}.db"));
    let out_dir_str = out_dir.display().to_string();
    let db_path_str = db_path.display().to_string();

    // Best-effort cleanup of prior runs (re-running the test should be
    // idempotent — the helper opens the DB additively).
    let _ = std::fs::remove_dir_all(&out_dir);
    let _ = std::fs::remove_file(&db_path);

    let out = run_scan_semgrep(&[
        "--output",
        &out_dir_str,
        "--persist",
        "--db",
        &db_path_str,
    ]);

    assert!(
        out.status.success(),
        "scan semgrep --persist must succeed; got {:?}, stderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr),
    );

    // Envelope assertions.
    let stdout = String::from_utf8_lossy(&out.stdout);
    let v: serde_json::Value =
        serde_json::from_str(&stdout).expect("stdout is JSON");
    assert_eq!(
        v.get("db_path").and_then(|x| x.as_str()),
        Some(db_path_str.as_str()),
        "envelope db_path must echo --db; got: {v}"
    );
    let scan = v
        .get("semgrep_scan")
        .expect("envelope must include semgrep_scan when --persist is set");
    assert_eq!(
        scan.get("ran").and_then(|x| x.as_bool()),
        Some(true),
        "with semgrep on PATH, semgrep_scan.ran must be true; got: {scan}"
    );

    // DB existence + schema gate (acceptance gate 4).
    assert!(
        db_path.exists(),
        "--persist must create the SQLite DB at --db; missing at {}",
        db_path.display()
    );
    let conn = rusqlite::Connection::open(&db_path).expect("open persisted DB");

    // semgrep_hits view exists (the documented projection over findings.source='semgrep').
    let view_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='view' AND name='semgrep_hits'",
            [],
            |r| r.get(0),
        )
        .expect("query sqlite_master");
    assert_eq!(
        view_count, 1,
        "semgrep_hits view must exist in persisted DB (gate 4)"
    );

    // semgrep_hotspots view exists too (gate 4 lists both).
    let hotspots_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='view' AND name='semgrep_hotspots'",
            [],
            |r| r.get(0),
        )
        .expect("query sqlite_master");
    assert_eq!(
        hotspots_count, 1,
        "semgrep_hotspots view must exist in persisted DB (gate 4)"
    );

    // ≥1 row in findings under source='semgrep' (acceptance gate 5).
    // semgrep --config auto on a real RN APK reliably produces hits;
    // if it doesn't, the test surfaces it loudly rather than silent-pass.
    let hit_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM findings WHERE source = 'semgrep'",
            [],
            |r| r.get(0),
        )
        .expect("query findings");
    assert!(
        hit_count >= 1,
        "expected ≥1 semgrep finding persisted under source='semgrep' on probe APK; got {hit_count}. \
Stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Cleanup.
    drop(conn);
    let _ = std::fs::remove_dir_all(&out_dir);
    let _ = std::fs::remove_file(&db_path);
}
