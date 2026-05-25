#![cfg(feature = "mcp")]
//! Rejection-reason matrix for `mcp::is_allowed_load_path`.
//!
//! Path validation at the MCP parameter boundary. Each test names a
//! rejection reason from the acceptance gates and asserts the helper
//! returns an error whose message is informative enough for caller
//! diagnostics but does NOT confirm the existence of out-of-base files
//! via shape (the "don't confirm /etc/shadow exists by error message
//! shape" clause).
//!
//! Each test is hermetic — `tempfile` provides the symlink + traversal
//! scaffolding so the suite passes on any *nix host without external
//! filesystem assumptions. The `/proc` / `/sys` checks use the real
//! kernel mounts since those are universal on Linux test hosts.

use droidsaw::mcp::{is_allowed_load_path, PathRole};
use tempfile::TempDir;

/// Cargo runs tests in parallel inside one process; `DROIDSAW_MCP_ROOT`
/// is process-wide. Any test that reads or mutates the env serializes
/// behind this mutex — without it, the env-mutating test races with
/// every other test that calls `is_allowed_load_path` (which reads the
/// env unconditionally inside its body).
static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn lock_env() -> std::sync::MutexGuard<'static, ()> {
    ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

#[test]
fn empty_string_rejected() {
    let _env_guard = lock_env();
    let err = is_allowed_load_path("", PathRole::LoadInput).expect_err("empty must Err");
    assert!(
        err.to_string().contains("path is empty"),
        "got: {err:?}"
    );
}

#[test]
fn nul_byte_rejected() {
    let _env_guard = lock_env();
    let err = is_allowed_load_path("/tmp/foo\0bar", PathRole::LoadInput)
        .expect_err("NUL byte must Err");
    assert!(
        err.to_string().contains("NUL byte"),
        "got: {err:?}"
    );
}

#[test]
fn nonexistent_load_input_rejected() {
    let _env_guard = lock_env();
    let err = is_allowed_load_path("/nonexistent/never/exists.apk", PathRole::LoadInput)
        .expect_err("missing path must Err");
    assert!(
        err.to_string().contains("canonicalization failed"),
        "got: {err:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn dotdot_traversal_into_etc_rejected() {
    let _env_guard = lock_env();
    // ".." traversal — `canonicalize` normalizes the path. After
    // canonicalization the trailing `/etc/passwd` is now rejected by
    // the unified READ_FORBIDDEN denylist. The path RESOLVES but the
    // prefix check fires before the helper returns the raw `..`-containing
    // string back to the caller.
    //
    // Linux-only: macOS tempdir is `/private/var/folders/<rand>/<rand>/T/`,
    // 4 levels deep; the `../../../etc/passwd` traversal lands at a
    // non-existent path and canonicalize errors before the denylist check.
    let tmp = TempDir::new().unwrap();
    let traverse = format!("{}/../../../etc/passwd", tmp.path().display());
    let err = is_allowed_load_path(&traverse, PathRole::LoadInput)
        .expect_err("/etc/passwd must be rejected by unified denylist");
    assert!(
        err.to_string().contains("restricted system tree"),
        "got: {err:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn proc_path_rejected() {
    // Linux-only: `/proc/` doesn't exist on macOS; canonicalize errors
    // with "No such file" before the denylist check. The same denylist
    // entry is verified on Mac via the sibling `etc_passwd_read_blocked`
    // test in `mcp_path_security.rs` (read-forbidden is one denylist).
    let _env_guard = lock_env();
    let err = is_allowed_load_path("/proc/self/environ", PathRole::LoadInput)
        .expect_err("/proc/* must Err");
    assert!(
        err.to_string().contains("/proc/"),
        "expected /proc/ rejection, got: {err:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn sys_path_rejected() {
    // Linux-only: `/sys/` doesn't exist on macOS; canonicalize errors
    // with "No such file" before the denylist check.
    let _env_guard = lock_env();
    let err = is_allowed_load_path("/sys/class", PathRole::LoadDirectory)
        .expect_err("/sys/* must Err");
    assert!(
        err.to_string().contains("/sys/"),
        "expected /sys/ rejection, got: {err:?}"
    );
}

#[test]
fn dev_path_rejected() {
    let _env_guard = lock_env();
    let err = is_allowed_load_path("/dev/null", PathRole::LoadInput)
        .expect_err("/dev/* must Err");
    assert!(
        err.to_string().contains("/dev/"),
        "expected /dev/ rejection, got: {err:?}"
    );
}

#[test]
fn load_input_rejects_directory() {
    let _env_guard = lock_env();
    let tmp = TempDir::new().unwrap();
    let err = is_allowed_load_path(&tmp.path().display().to_string(), PathRole::LoadInput)
        .expect_err("LoadInput on dir must Err");
    assert!(
        err.to_string().contains("regular file"),
        "got: {err:?}"
    );
}

#[test]
fn load_directory_rejects_file() {
    let _env_guard = lock_env();
    let tmp = TempDir::new().unwrap();
    let file = tmp.path().join("a.txt");
    std::fs::write(&file, b"x").unwrap();
    let err = is_allowed_load_path(&file.display().to_string(), PathRole::LoadDirectory)
        .expect_err("LoadDirectory on file must Err");
    assert!(
        err.to_string().contains("directory"),
        "got: {err:?}"
    );
}

#[test]
fn load_input_accepts_existing_file() {
    let _env_guard = lock_env();
    let tmp = TempDir::new().unwrap();
    let file = tmp.path().join("input.apk");
    std::fs::write(&file, b"PK\x03\x04").unwrap();
    let canon = is_allowed_load_path(&file.display().to_string(), PathRole::LoadInput)
        .expect("existing file must be accepted");
    // Canonicalized — symlinks resolved, `..` normalized.
    assert!(canon.is_absolute(), "canonical path must be absolute");
    assert_eq!(canon.file_name(), file.file_name());
}

#[test]
fn write_output_accepts_nonexistent_file_in_existing_dir() {
    let _env_guard = lock_env();
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().join("not-yet-created.json");
    let canon = is_allowed_load_path(&target.display().to_string(), PathRole::WriteOutput)
        .expect("WriteOutput in existing parent must be accepted");
    assert!(canon.is_absolute(), "canonical path must be absolute");
    assert_eq!(canon.file_name(), target.file_name());
}

#[test]
fn write_output_rejects_nonexistent_parent() {
    let _env_guard = lock_env();
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().join("not-here").join("not-yet-created.json");
    let err = is_allowed_load_path(&target.display().to_string(), PathRole::WriteOutput)
        .expect_err("WriteOutput with missing parent must Err");
    assert!(
        err.to_string().contains("parent canonicalization"),
        "got: {err:?}"
    );
}

#[test]
fn root_prefix_rejected_when_set() {
    let _env_guard = lock_env();
    // Configure DROIDSAW_MCP_ROOT to a temp dir. A file CREATED inside
    // it is accepted; one OUTSIDE is rejected even when otherwise
    // valid.
    //
    // Note: env vars are process-wide; tests that read DROIDSAW_MCP_ROOT
    // must not run in parallel. We serialize this single test on its
    // own behavior.
    let tmp = TempDir::new().unwrap();
    let inside = tmp.path().join("inside.apk");
    std::fs::write(&inside, b"x").unwrap();

    // Save + restore prior env.
    let prior = std::env::var("DROIDSAW_MCP_ROOT").ok();
    // SAFETY: tests acknowledge process-wide mutation; serialized within
    // this single test function.
    unsafe {
        std::env::set_var("DROIDSAW_MCP_ROOT", tmp.path());
    }

    // Inside the root: accepted.
    let inside_result =
        is_allowed_load_path(&inside.display().to_string(), PathRole::LoadInput);

    // Outside the root: use a second temp dir (lives in /tmp but outside
    // the sandbox). /etc/hostname was the previous canary but /etc/ is now
    // in READ_FORBIDDEN; a /tmp path that is not inside the sandbox is the
    // correct "outside root, not denied" probe.
    let outside_tmp = TempDir::new().unwrap();
    let outside_file = outside_tmp.path().join("outside.apk");
    std::fs::write(&outside_file, b"x").unwrap();
    let outside_result =
        is_allowed_load_path(&outside_file.display().to_string(), PathRole::LoadInput);

    // Restore env before any panic.
    unsafe {
        match prior {
            Some(v) => std::env::set_var("DROIDSAW_MCP_ROOT", v),
            None => std::env::remove_var("DROIDSAW_MCP_ROOT"),
        }
    }

    inside_result.expect("inside-root file must be accepted");
    let err = outside_result.expect_err("outside-root file must Err");
    assert!(
        err.to_string().contains("DROIDSAW_MCP_ROOT"),
        "got: {err:?}"
    );
}
