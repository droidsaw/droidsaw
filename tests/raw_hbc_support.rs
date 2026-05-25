//! Integration tests for raw-HBC input support.
//!
//! Three gates:
//!   1. `CrossLayerContext::parse` accepts a bare `.hbc` file (no APK wrapper).
//!   2. `require_apk()` on a raw-HBC context returns a typed error, not a panic.
//!   3. Unrecognized input magic bytes produce a typed `"unrecognized input"` error.

use std::path::PathBuf;

use droidsaw::context::CrossLayerContext;

/// Valid v94 HBC fixture carried by the bench crate. Chosen because it has a
/// well-formed header and function table (parses clean) and the path is stable
/// across worktrees (bench-vendored).
fn sample_hbc_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("worktree has parent")
        .join("droidsaw-bench/vendor/py-src/hermes-dec/tests/version-94/sample.hbc")
}

#[test]
fn parses_raw_hbc_without_apk_wrapper() {
    let path = sample_hbc_path();
    assert!(path.exists(), "test fixture missing: {}", path.display());

    let ctx = CrossLayerContext::parse(&path, None).expect("raw HBC must parse");

    assert!(ctx.apk.is_none(), "raw HBC context must have apk=None");
    assert!(ctx.hbc.is_some(), "raw HBC context must populate hbc slot");
    assert!(ctx.dex.is_empty(), "raw HBC context must have empty dex vec");
    assert_eq!(ctx.path, path.to_string_lossy());
}

#[test]
fn require_apk_returns_typed_error_for_raw_hbc() {
    let path = sample_hbc_path();
    let ctx = CrossLayerContext::parse(&path, None).expect("raw HBC must parse");

    let err = ctx.require_apk().expect_err("require_apk must error on raw HBC");
    let msg = format!("{err:#}").to_lowercase();
    assert!(
        msg.contains("requires an apk"),
        "require_apk error must mention 'requires an apk'; got {msg:?}"
    );
}

#[test]
fn unrecognized_magic_bytes_surface_typed_error() {
    let tmp = std::env::temp_dir().join("droidsaw-raw-hbc-unrecognized.bin");
    std::fs::write(&tmp, b"GARBAGE\x00\x01\x02\x03\x04\x05\x06\x07\x08").unwrap();

    let err = match CrossLayerContext::parse(&tmp, None) {
        Ok(_) => panic!("garbage bytes must not parse as a valid context"),
        Err(e) => e,
    };
    let msg = format!("{err:#}").to_lowercase();
    assert!(
        msg.contains("unrecognized input"),
        "unrecognized magic must produce 'unrecognized input' error; got {msg:?}"
    );

    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn hbc_info_tolerates_raw_hbc() {
    // `hbc info` / `info` should work on raw HBC: we just ask for the top-level
    // layer summary. This is a regression guard: `droidsaw info <path.hbc>`
    // reports HBC version + layer summary even when input is a raw HBC.
    let path = sample_hbc_path();
    let ctx = CrossLayerContext::parse(&path, None).expect("raw HBC must parse");

    let value = droidsaw::commands::info(&ctx).expect("info must run on raw HBC");
    let layers = value
        .get("info")
        .and_then(|i| i.get("layers"))
        .expect("info.layers must be present");
    assert_eq!(layers.get("hbc_present").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(layers.get("has_manifest").and_then(|v| v.as_bool()), Some(false));
    assert_eq!(layers.get("dex_count").and_then(|v| v.as_u64()), Some(0));
    // native_lib_abis is an empty vec for raw HBC (no APK container).
    let abis = layers.get("native_lib_abis").and_then(|v| v.as_array());
    assert_eq!(abis.map(|a| a.is_empty()), Some(true));
}

#[test]
fn signing_errors_on_raw_hbc() {
    // Negative case: a command that genuinely needs APK surfaces a typed error
    // on raw-HBC input rather than panicking.
    let path = sample_hbc_path();
    let ctx = CrossLayerContext::parse(&path, None).expect("raw HBC must parse");

    let err = droidsaw::commands::signing(&ctx).expect_err("signing must not work on raw HBC");
    let msg = format!("{err:#}").to_lowercase();
    assert!(
        msg.contains("requires an apk"),
        "signing error must surface require_apk's message; got {msg:?}"
    );
}
