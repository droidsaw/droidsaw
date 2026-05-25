#![cfg(feature = "mcp")]
//! Rejection-reason matrix for `mcp::is_allowed_path` write role.
//!
//! Write-path validation at the MCP parameter boundary
//! (arbitrary-file-write primitive via 5 tools with caller-controlled
//! write paths). Each test names a rejection reason from the
//! acceptance gates.
//!
//! Revised per THIRD-OPTION: `WritePathRole` and
//! `is_allowed_write_path` collapsed into unified `PathRole::WriteOutput`
//! and `is_allowed_path`. `DROIDSAW_MCP_WRITE_ROOT` merged into
//! `DROIDSAW_MCP_ROOT` (one env var for both read and write sandboxing).
//!
//! Tests are hermetic — `tempfile` provides scaffolding; `/etc/` and
//! `/proc/` checks use real filesystem paths that are universal on Linux.

use droidsaw::mcp::{is_allowed_path, PathRole};
use tempfile::TempDir;

/// Cargo runs tests in parallel inside one process; `DROIDSAW_MCP_ROOT`
/// is process-wide. Tests that mutate env serialize behind this mutex.
static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn lock_env() -> std::sync::MutexGuard<'static, ()> {
    ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

// ── basic rejection reasons ───────────────────────────────────────────

#[test]
fn empty_string_rejected() {
    let _g = lock_env();
    let err = is_allowed_path("", PathRole::WriteOutput).expect_err("empty must Err");
    assert!(
        err.to_string().contains("empty"),
        "got: {err:?}"
    );
}

#[test]
fn nul_byte_rejected() {
    let _g = lock_env();
    let err = is_allowed_path("/tmp/foo\0bar", PathRole::WriteOutput)
        .expect_err("NUL byte must Err");
    assert!(
        err.to_string().contains("NUL byte"),
        "got: {err:?}"
    );
}

// ── /etc/ write blocked (the cron.d scenario) ────────────────────────

#[test]
fn etc_cron_d_rejected_write_output() {
    let _g = lock_env();
    let err = is_allowed_path("/etc/cron.d/evil.sql", PathRole::WriteOutput)
        .expect_err("/etc/ write must Err");
    let msg = err.to_string();
    assert!(
        msg.contains("restricted system tree"),
        "got: {msg}"
    );
    // Must NOT reveal the canonicalized full path that would confirm /etc/cron.d exists.
    assert!(
        !msg.contains("cron.d"),
        "error must not confirm /etc/cron.d shape; got: {msg}"
    );
}

#[test]
fn etc_passwd_rejected_write_output() {
    let _g = lock_env();
    let err = is_allowed_path("/etc/passwd", PathRole::WriteOutput)
        .expect_err("/etc/ write must Err");
    assert!(
        err.to_string().contains("restricted system tree"),
        "got: {err:?}"
    );
}

// ── /etc/ also rejected for LoadInput ──────────────────────────────────

#[test]
fn etc_passwd_rejected_load_input() {
    let _g = lock_env();
    // This is the A4 security gap: previously `/etc/passwd` was accepted
    // by LoadInput under default config (no DROIDSAW_MCP_ROOT). It is now
    // rejected by the unified READ_FORBIDDEN denylist.
    let err = is_allowed_path("/etc/passwd", PathRole::LoadInput)
        .expect_err("/etc/passwd must Err for LoadInput");
    assert!(
        err.to_string().contains("restricted system tree"),
        "got: {err:?}"
    );
}

#[test]
fn etc_rejected_write_output_unified_denylist() {
    let _g = lock_env();
    // /etc/ appears in both READ_FORBIDDEN (read roles) and the WriteOutput
    // extended denylist. Confirm it is blocked for WriteOutput even without
    // DROIDSAW_MCP_ROOT being set.
    let err = is_allowed_path("/etc/hostname", PathRole::WriteOutput)
        .expect_err("/etc/ write must Err");
    assert!(
        err.to_string().contains("restricted system tree"),
        "got: {err:?}"
    );
}

// ── /proc/, /sys/, /dev/, /run/secrets/ still blocked ─────────────────

#[test]
fn proc_rejected() {
    let _g = lock_env();
    // /proc/ itself exists on Linux; use a sub-path whose parent exists.
    let err = is_allowed_path("/proc/self/evil", PathRole::WriteOutput)
        .expect_err("/proc/ must Err");
    assert!(
        err.to_string().contains("restricted system tree"),
        "got: {err:?}"
    );
}

// ── /var/lib/ blocked ────────────────────────────────────────────────

#[test]
fn var_lib_rejected() {
    let _g = lock_env();
    // /var/lib/ may exist; we test the prefix regardless of entry existence
    // by checking the rejection fires after parent canonicalization.
    // If /var/lib does not exist the parent-canon fails first — either
    // error path is acceptable for a "rejected" assertion.
    let res = is_allowed_path("/var/lib/droidsaw-evil.db", PathRole::WriteOutput);
    assert!(res.is_err(), "write into /var/lib/ must be rejected");
}

// ── system bin dirs blocked ───────────────────────────────────────────

#[test]
fn usr_bin_rejected() {
    let _g = lock_env();
    let res = is_allowed_path("/usr/bin/evil", PathRole::WriteOutput);
    assert!(res.is_err(), "write into /usr/bin/ must be rejected");
}

// ── symlink into /etc/ blocked ────────────────────────────────────────

#[test]
fn symlink_into_etc_rejected() {
    let _g = lock_env();
    let tmp = TempDir::new().unwrap();

    // Create a symlink: tmp/link -> /etc
    let link = tmp.path().join("link");
    std::os::unix::fs::symlink("/etc", &link).unwrap();

    // Attempt to write through the symlink: tmp/link/evil.sql
    let target = format!("{}/evil.sql", link.display());
    let err = is_allowed_path(&target, PathRole::WriteOutput)
        .expect_err("symlink into /etc/ must Err");
    assert!(
        err.to_string().contains("restricted system tree"),
        "got: {err:?}"
    );
}

// ── happy-path: /tmp/ write accepted ──────────────────────────────────

#[test]
fn tmp_write_accepted_sqlite() {
    let _g = lock_env();
    // /tmp always exists so the parent canonicalization succeeds.
    let path = is_allowed_path("/tmp/droidsaw-test-output.db", PathRole::WriteOutput)
        .expect("/tmp/ write must be accepted");
    // Canonicalized path must be absolute and start with /tmp.
    assert!(
        path.starts_with("/tmp"),
        "expected /tmp/… got: {path:?}"
    );
}

#[test]
fn tmp_write_accepted_text_output() {
    let _g = lock_env();
    let path =
        is_allowed_path("/tmp/droidsaw-trufflehog.txt", PathRole::WriteOutput)
            .expect("/tmp/ write must be accepted");
    assert!(path.starts_with("/tmp"), "got: {path:?}");
}

// ── DROIDSAW_MCP_ROOT constrains both read and write ──────────────────

#[test]
fn unified_root_inside_write_accepted() {
    let _g = lock_env();
    let tmp = TempDir::new().unwrap();
    let sandbox = tmp.path().to_str().unwrap().to_string();

    // SAFETY: serialized by ENV_LOCK mutex above; no other threads reading
    // DROIDSAW_MCP_ROOT while this guard is held.
    unsafe { std::env::set_var("DROIDSAW_MCP_ROOT", &sandbox) };
    let result = is_allowed_path(
        &format!("{}/corpus.sqlite", sandbox),
        PathRole::WriteOutput,
    );
    unsafe { std::env::remove_var("DROIDSAW_MCP_ROOT") };

    result.expect("write path inside DROIDSAW_MCP_ROOT must be accepted");
}

#[test]
fn unified_root_outside_write_rejected() {
    let _g = lock_env();
    let tmp = TempDir::new().unwrap();
    let sandbox = tmp.path().to_str().unwrap().to_string();

    // SAFETY: serialized by ENV_LOCK mutex above.
    unsafe { std::env::set_var("DROIDSAW_MCP_ROOT", &sandbox) };
    let err = is_allowed_path("/tmp/droidsaw-outside.db", PathRole::WriteOutput)
        .expect_err("write path outside DROIDSAW_MCP_ROOT must Err");
    unsafe { std::env::remove_var("DROIDSAW_MCP_ROOT") };

    assert!(
        err.to_string().contains("outside the configured"),
        "got: {err:?}"
    );
}

#[test]
fn unified_root_outside_read_rejected() {
    let _g = lock_env();
    let tmp = TempDir::new().unwrap();
    // Create a real file inside the sandbox for the "inside" case.
    let inside = tmp.path().join("input.apk");
    std::fs::write(&inside, b"PK\x03\x04").unwrap();
    let sandbox = tmp.path().to_str().unwrap().to_string();

    // SAFETY: serialized by ENV_LOCK mutex.
    unsafe { std::env::set_var("DROIDSAW_MCP_ROOT", &sandbox) };
    // A file outside the sandbox (but valid otherwise) must be rejected.
    // Note: /etc/ would be caught by denylist first; use /tmp/outside.apk
    // which is not in the denylist but outside the sandbox.
    let tmp2 = TempDir::new().unwrap();
    let outside = tmp2.path().join("outside.apk");
    std::fs::write(&outside, b"PK\x03\x04").unwrap();
    let outside_result =
        is_allowed_path(&outside.display().to_string(), PathRole::LoadInput);
    unsafe { std::env::remove_var("DROIDSAW_MCP_ROOT") };

    let err = outside_result.expect_err("read path outside DROIDSAW_MCP_ROOT must Err");
    assert!(
        err.to_string().contains("DROIDSAW_MCP_ROOT"),
        "got: {err:?}"
    );
}

// ── no-parent-component rejected ─────────────────────────────────────

#[test]
fn root_path_rejected() {
    let _g = lock_env();
    // "/" has no parent and no file-name — should be rejected.
    let err = is_allowed_path("/", PathRole::WriteOutput)
        .expect_err("bare / must Err");
    // Either "no file-name component" or "no parent directory component" is acceptable.
    let msg = err.to_string();
    assert!(
        msg.contains("no file-name") || msg.contains("no parent"),
        "got: {msg}"
    );
}
