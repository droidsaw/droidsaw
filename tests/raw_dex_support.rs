//! Integration tests for raw-DEX input support.
//!
//! Symmetric mirror of `tests/raw_hbc_support.rs`. Exercises four gates:
//!   1. `CrossLayerContext::parse` accepts a bare `.dex` file (no APK wrapper).
//!   2. `require_apk()` on a raw-DEX context returns a typed error, not a panic.
//!   3. `commands::info` runs on raw DEX and reports DEX metadata.
//!   4. A strict-APK command (`signing`) surfaces a typed error envelope, not a panic.

use std::path::PathBuf;

use droidsaw::context::CrossLayerContext;

/// Canonical DEX test fixture. Version 035.
fn classes_dex_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("worktree has parent")
        .join("droidsaw-dex/tests/fixtures/classes.dex")
}

#[test]
fn parses_raw_dex_without_apk_wrapper() {
    let path = classes_dex_path();
    assert!(path.exists(), "test fixture missing: {}", path.display());

    let ctx = CrossLayerContext::parse(&path, None).expect("raw DEX must parse");

    assert!(ctx.apk.is_none(), "raw DEX context must have apk=None");
    assert!(ctx.hbc.is_none(), "raw DEX context must have hbc=None");
    assert_eq!(ctx.dex.len(), 1, "raw DEX context must have exactly one DexFile");
    assert!(
        ctx.dex_direct_bytes.is_some(),
        "raw DEX context must retain raw bytes for xrefs / semgrep / etc."
    );
    assert_eq!(ctx.path, path.to_string_lossy());

    // Spot-check the helper: index 0 returns the raw bytes, index 1 returns None.
    let bytes0 = ctx.dex_bytes(0).expect("dex_bytes(0) must yield raw-DEX bytes");
    assert!(bytes0.starts_with(b"dex\n"), "raw-DEX bytes must start with dex\\n magic");
    assert!(ctx.dex_bytes(1).is_none(), "only one DEX in raw-DEX context");
}

#[test]
fn require_apk_returns_typed_error_for_raw_dex() {
    let path = classes_dex_path();
    let ctx = CrossLayerContext::parse(&path, None).expect("raw DEX must parse");

    let err = ctx.require_apk().expect_err("require_apk must error on raw DEX");
    let msg = format!("{err:#}").to_lowercase();
    assert!(
        msg.contains("requires an apk"),
        "require_apk error must mention 'requires an apk'; got {msg:?}"
    );
}

#[test]
fn dex_info_tolerates_raw_dex() {
    let path = classes_dex_path();
    let ctx = CrossLayerContext::parse(&path, None).expect("raw DEX must parse");

    let value = droidsaw::commands::info(&ctx).expect("info must run on raw DEX");
    let layers = value
        .get("info")
        .and_then(|i| i.get("layers"))
        .expect("info.layers must be present");
    assert_eq!(layers.get("dex_count").and_then(|v| v.as_u64()), Some(1));
    assert_eq!(layers.get("hbc_present").and_then(|v| v.as_bool()), Some(false));
    assert_eq!(layers.get("has_manifest").and_then(|v| v.as_bool()), Some(false));
    let abis = layers.get("native_lib_abis").and_then(|v| v.as_array());
    assert_eq!(abis.map(|a| a.is_empty()), Some(true));
    // DEX versions vector must be non-empty (the parsed DexFile contributes its
    // version string, e.g. "035").
    let versions = layers.get("dex_versions").and_then(|v| v.as_array());
    assert_eq!(versions.map(|v| v.len()), Some(1));
}

#[test]
fn signing_errors_on_raw_dex() {
    let path = classes_dex_path();
    let ctx = CrossLayerContext::parse(&path, None).expect("raw DEX must parse");

    let err = droidsaw::commands::signing(&ctx).expect_err("signing must not work on raw DEX");
    let msg = format!("{err:#}").to_lowercase();
    assert!(
        msg.contains("requires an apk"),
        "signing error must surface require_apk's message; got {msg:?}"
    );
}

#[test]
fn unrecognized_fourth_byte_falls_through_to_unrecognized_input() {
    // A file starting with `dex` but not `dex\n` must NOT route to the raw-DEX
    // branch — the magic is 4 bytes including the \n. This locks the prefix so
    // a malformed DEX with a different 4th byte surfaces "unrecognized input"
    // rather than being misrouted to DexFile::parse.
    let tmp = std::env::temp_dir().join("droidsaw-raw-dex-bad-prefix.bin");
    std::fs::write(&tmp, b"dex\x00035\x00padding").unwrap();

    let err = match CrossLayerContext::parse(&tmp, None) {
        Ok(_) => panic!("malformed magic must not parse as a valid context"),
        Err(e) => e,
    };
    let msg = format!("{err:#}").to_lowercase();
    assert!(
        msg.contains("unrecognized input"),
        "bad prefix must produce 'unrecognized input' error; got {msg:?}"
    );

    let _ = std::fs::remove_file(&tmp);
}
