#![cfg(feature = "mcp")]
//! Canonical acceptance-gate tests for `mcp-path-allowlist` (A4).
//!
//! Two canonical attack-class cases: reading `/etc/passwd` and writing
//! to `/etc/cron.d/`. Both must be blocked by the unified
//! `is_allowed_path` helper. The broader rejection matrix (NUL byte,
//! empty string, non-UTF-8, role-kind mismatch, DROIDSAW_MCP_ROOT
//! enforcement) is covered in the sibling suites `mcp_path_allowlist.rs`
//! (read) and `mcp_write_path_allowlist.rs` (write); this file pins the
//! two named attack shapes plus the new escape-hatch and combined-role
//! mechanisms A4 ships:
//!
//! 1. `--allowed-read-path` / `--allowed-write-path` operator opt-in.
//! 2. `PathRole::LoadInputOrDirectory` for `apk_yara`'s rules parameter.

use droidsaw::mcp::{is_allowed_path, PathRole};

/// Cargo runs tests in parallel inside one process; the env vars
/// `DROIDSAW_MCP_ROOT`, `DROIDSAW_MCP_ALLOWED_READ_PATH`, and
/// `DROIDSAW_MCP_ALLOWED_WRITE_PATH` are process-wide. Tests that
/// mutate env serialize behind this mutex.
static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn lock_env() -> std::sync::MutexGuard<'static, ()> {
    ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// Clear all three env vars that `is_allowed_path` consults, restoring
/// the default-deny posture. Called at test start to neutralize any
/// state left by a previously-run sibling test.
fn clear_path_env() {
    // SAFETY: `remove_var` is unsafe on Rust 1.95+ for the same reason
    // as `set_var` — env mutation in a multi-threaded process. The
    // ENV_LOCK serializes all path-env mutators in this test binary;
    // sibling test files have their own ENV_LOCKs and run in separate
    // binaries (cargo test gives each `tests/*.rs` a separate process).
    unsafe {
        std::env::remove_var("DROIDSAW_MCP_ROOT");
        std::env::remove_var("DROIDSAW_MCP_ALLOWED_READ_PATH");
        std::env::remove_var("DROIDSAW_MCP_ALLOWED_WRITE_PATH");
    }
}

// ── Canonical acceptance gates (the two canonical attack shapes) ──────

#[test]
fn etc_passwd_read_blocked() {
    let _g = lock_env();
    clear_path_env();
    let err = is_allowed_path("/etc/passwd", PathRole::LoadInput)
        .expect_err("Gate: /etc/passwd read must be blocked");
    assert!(
        err.to_string().contains("restricted system tree"),
        "got: {err:?}"
    );
}

#[test]
fn etc_write_blocked() {
    let _g = lock_env();
    clear_path_env();
    // Gate: writes under `/etc/` must be blocked (the `/etc/cron.d/`
    // scenario is a subset). We use a file
    // directly under `/etc/` rather than `/etc/cron.d/<file>` because
    // `/etc/cron.d/` doesn't exist on every supported host (notably
    // macOS, which doesn't ship cron.d) and the WriteOutput
    // canonicalize-parent step would error before the denylist check.
    // The `/etc/` denylist entry catches both `/etc/passwd` and
    // `/etc/cron.d/evil.sh` with equal force.
    let err = is_allowed_path("/etc/evil-write-target.sh", PathRole::WriteOutput)
        .expect_err("Gate: /etc/ write must be blocked");
    let msg = err.to_string();
    assert!(
        msg.contains("restricted system tree"),
        "got: {msg}"
    );
}

// ── Operator-opt-in escape hatch (A4 new mechanism) ────────────────────

#[test]
fn allowed_read_path_exempts_read_denylist() {
    let _g = lock_env();
    clear_path_env();
    // Operator opts in to `/etc/hosts` reads (a legitimate audit
    // case — operator inspecting their own host config). Without
    // the opt-in this would 403 with `restricted system tree`.
    // SAFETY: ENV_LOCK serializes all writers in this binary.
    unsafe { std::env::set_var("DROIDSAW_MCP_ALLOWED_READ_PATH", "/etc/hosts") };
    let result = is_allowed_path("/etc/hosts", PathRole::LoadInput);
    assert!(
        result.is_ok(),
        "explicit allow-prefix must exempt the denylist; got: {result:?}"
    );
}

#[test]
fn allowed_write_path_exempts_write_denylist() {
    let _g = lock_env();
    clear_path_env();
    // Operator opts in to `/etc/` writes (operator-managed
    // config dir). The WriteOutput role's parent-canonicalize step
    // requires the parent dir to exist; `/etc/` exists on every
    // supported host so the canonicalize succeeds. Without the opt-in
    // this would 403 with `restricted system tree`.
    // SAFETY: ENV_LOCK serializes all writers in this binary.
    unsafe { std::env::set_var("DROIDSAW_MCP_ALLOWED_WRITE_PATH", "/etc") };
    let result = is_allowed_path("/etc/probe-write-target.txt", PathRole::WriteOutput);
    assert!(
        result.is_ok(),
        "explicit allow-prefix must exempt the write denylist; got: {result:?}"
    );
}

#[test]
fn allowed_read_path_does_not_exempt_write_denylist() {
    let _g = lock_env();
    clear_path_env();
    // Operator allowed `/etc/` for READS only. WRITE to `/etc/<file>`
    // must still 403 — the allow-prefix is role-scoped, not blanket.
    // SAFETY: ENV_LOCK serializes all writers in this binary.
    unsafe { std::env::set_var("DROIDSAW_MCP_ALLOWED_READ_PATH", "/etc") };
    let err = is_allowed_path("/etc/evil-write-target.sh", PathRole::WriteOutput)
        .expect_err("read-allow must not exempt write-denylist");
    assert!(
        err.to_string().contains("restricted system tree"),
        "got: {err:?}"
    );
}

#[test]
fn multiple_allow_prefixes_colon_separated() {
    let _g = lock_env();
    clear_path_env();
    // `--allowed-read-path /etc/hosts --allowed-read-path /etc/resolv.conf`
    // (or env-var colon-form `/etc/hosts:/etc/resolv.conf`) both work.
    // SAFETY: ENV_LOCK serializes all writers in this binary.
    unsafe {
        std::env::set_var(
            "DROIDSAW_MCP_ALLOWED_READ_PATH",
            "/etc/hosts:/etc/resolv.conf",
        )
    };
    assert!(is_allowed_path("/etc/hosts", PathRole::LoadInput).is_ok());
    assert!(is_allowed_path("/etc/resolv.conf", PathRole::LoadInput).is_ok());
    // A third /etc/ path NOT in the allow set is still rejected.
    let err = is_allowed_path("/etc/passwd", PathRole::LoadInput)
        .expect_err("/etc/passwd not in allow set must 403");
    assert!(
        err.to_string().contains("restricted system tree"),
        "got: {err:?}"
    );
}

#[test]
fn allowed_read_path_cannot_escape_droidsaw_mcp_root() {
    let _g = lock_env();
    clear_path_env();
    // DROIDSAW_MCP_ROOT is the hard sandbox. Even with explicit
    // allow-prefix, paths outside the root must still 403 — the
    // operator can punch denylist holes but cannot leave the root.
    let temp = tempfile::tempdir().expect("tempdir");
    let temp_str = temp
        .path()
        .canonicalize()
        .expect("canon temp")
        .to_string_lossy()
        .into_owned();
    // SAFETY: ENV_LOCK serializes all writers in this binary.
    unsafe {
        std::env::set_var("DROIDSAW_MCP_ROOT", &temp_str);
        std::env::set_var("DROIDSAW_MCP_ALLOWED_READ_PATH", "/etc/hosts");
    }
    let err = is_allowed_path("/etc/hosts", PathRole::LoadInput)
        .expect_err("allow-prefix must not bypass DROIDSAW_MCP_ROOT");
    assert!(
        err.to_string().contains("outside the configured DROIDSAW_MCP_ROOT"),
        "expected DROIDSAW_MCP_ROOT rejection, got: {err:?}"
    );
}

// ── PathRole::LoadInputOrDirectory (A4 new role for apk_yara rules) ───

#[test]
fn load_input_or_directory_accepts_regular_file() {
    let _g = lock_env();
    clear_path_env();
    let tmp = tempfile::NamedTempFile::new().expect("tempfile");
    let path = tmp.path().to_string_lossy().into_owned();
    let result = is_allowed_path(&path, PathRole::LoadInputOrDirectory);
    assert!(
        result.is_ok(),
        "LoadInputOrDirectory must accept a regular file; got: {result:?}"
    );
}

#[test]
fn load_input_or_directory_accepts_directory() {
    let _g = lock_env();
    clear_path_env();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_string_lossy().into_owned();
    let result = is_allowed_path(&path, PathRole::LoadInputOrDirectory);
    assert!(
        result.is_ok(),
        "LoadInputOrDirectory must accept a directory; got: {result:?}"
    );
}

#[test]
fn load_input_or_directory_rejects_nonexistent() {
    let _g = lock_env();
    clear_path_env();
    let err = is_allowed_path(
        "/nonexistent/path/that/does/not/exist",
        PathRole::LoadInputOrDirectory,
    )
    .expect_err("nonexistent path must Err on canonicalize");
    assert!(
        err.to_string().contains("canonicalization failed"),
        "got: {err:?}"
    );
}

#[test]
fn load_input_or_directory_rejects_etc_passwd() {
    let _g = lock_env();
    clear_path_env();
    // The actual A4 attack shape: caller submits `/etc/passwd` as
    // the YARA rules path via `apk_yara`'s `rules` parameter. The
    // new validation site in `mcp/mod.rs::apk_yara` routes through
    // `is_allowed_path(p, LoadInputOrDirectory)` — must 403.
    let err = is_allowed_path("/etc/passwd", PathRole::LoadInputOrDirectory)
        .expect_err("LoadInputOrDirectory must apply denylist");
    assert!(
        err.to_string().contains("restricted system tree"),
        "got: {err:?}"
    );
}
