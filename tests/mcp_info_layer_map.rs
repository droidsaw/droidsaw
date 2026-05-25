//! Integration tests for the `layer_map` field in `mcp__droidsaw__info` output.
//!
//! Acceptance gates:
//!   1. `build_apk_info_response` with 2 synthetic DEX entries produces a
//!      `layer_map` array with 2 entries, correct layer IDs (`dex1`, `dex2`),
//!      correct entry names, correct `size_bytes`, and 64-char lowercase-hex
//!      `sha256` values.
//!   2. `apk_info()` on the `apk_matrix/multidex` fixture APK returns a
//!      `layer_map` with at least 2 entries, each with the expected fields.
//!   3. Empty `dex_entries` slice produces `layer_map: []` (non-APK inputs).
//!   4. SHA-256 values are distinct across entries with distinct content.

#![allow(
    clippy::cast_possible_truncation,
    reason = "PROOF: test harness uses small bounded values (literal sizes, fixture-driven indices); usize↔u32/u64 conversions are lossless on every supported target for these inputs."
)]

use droidsaw::commands::{build_apk_info_response, ApkInfoContext};
use droidsaw_apk::DexEntry;

/// Minimal valid DEX header: magic + version + null terminator + zero-padded
/// to 112 bytes (minimum DEX header size per the spec). Two distinct byte
/// patterns so the SHA-256 values differ.
fn make_dex_entry(name: &str, fill_byte: u8) -> DexEntry {
    let mut data = vec![0u8; 112];
    data[0] = b'd';
    data[1] = b'e';
    data[2] = b'x';
    data[3] = b'\n';
    data[4] = b'0';
    data[5] = b'3';
    data[6] = b'5';
    data[7] = 0x00; // null terminator
    // Fill remainder with the distinguishing byte so SHA-256 values differ.
    for b in data[8..].iter_mut() {
        *b = fill_byte;
    }
    DexEntry {
        name: name.to_string(),
        data,
        stats: None,
    }
}

#[test]
fn layer_map_has_correct_count_and_layer_ids() {
    let entries = [
        make_dex_entry("base:classes.dex", 0xAA),
        make_dex_entry("base:classes2.dex", 0xBB),
    ];
    let response = build_apk_info_response(
        ApkInfoContext { path: "/synthetic.apk", package: None, version_name: None, hbc_present: false, dex_count: 2, native_lib_abis: vec![], dex_entries: &entries, signer_summary: vec![], signer_summary_status: "ok", },
        &[],
    );

    let layer_map = response
        .get("layer_map")
        .and_then(|v| v.as_array())
        .expect("layer_map must be present");

    assert_eq!(layer_map.len(), 2, "layer_map should have one entry per DEX layer");

    let ids: Vec<&str> = layer_map
        .iter()
        .map(|e| e.get("layer_id").and_then(|v| v.as_str()).unwrap_or(""))
        .collect();
    assert_eq!(ids, ["dex1", "dex2"], "layer IDs are 1-based and sequential");
}

#[test]
fn layer_map_entry_names_match_dex_entry_names() {
    let entries = [
        make_dex_entry("base:classes.dex", 0x11),
        make_dex_entry("split_feature:classes.dex", 0x22),
    ];
    let response = build_apk_info_response(
        ApkInfoContext { path: "/split.apk", package: None, version_name: None, hbc_present: false, dex_count: 2, native_lib_abis: vec![], dex_entries: &entries, signer_summary: vec![], signer_summary_status: "ok", },
        &[],
    );

    let layer_map = response
        .get("layer_map")
        .and_then(|v| v.as_array())
        .expect("layer_map present");

    assert_eq!(
        layer_map[0].get("entry").and_then(|v| v.as_str()),
        Some("base:classes.dex"),
    );
    assert_eq!(
        layer_map[1].get("entry").and_then(|v| v.as_str()),
        Some("split_feature:classes.dex"),
    );
}

#[test]
fn layer_map_size_bytes_matches_data_length() {
    let entries = [make_dex_entry("base:classes.dex", 0x42)];
    let response = build_apk_info_response(
        ApkInfoContext { path: "/test.apk", package: None, version_name: None, hbc_present: false, dex_count: 1, native_lib_abis: vec![], dex_entries: &entries, signer_summary: vec![], signer_summary_status: "ok", },
        &[],
    );

    let layer_map = response
        .get("layer_map")
        .and_then(|v| v.as_array())
        .expect("layer_map present");

    let size = layer_map[0]
        .get("size_bytes")
        .and_then(|v| v.as_u64())
        .expect("size_bytes present");
    assert_eq!(size as usize, entries[0].data.len(), "size_bytes reflects data length");
}

#[test]
fn layer_map_sha256_is_64_char_lowercase_hex() {
    let entries = [make_dex_entry("base:classes.dex", 0x7F)];
    let response = build_apk_info_response(
        ApkInfoContext { path: "/test.apk", package: None, version_name: None, hbc_present: false, dex_count: 1, native_lib_abis: vec![], dex_entries: &entries, signer_summary: vec![], signer_summary_status: "ok", },
        &[],
    );

    let layer_map = response
        .get("layer_map")
        .and_then(|v| v.as_array())
        .expect("layer_map present");

    let sha256 = layer_map[0]
        .get("sha256")
        .and_then(|v| v.as_str())
        .expect("sha256 present");

    assert_eq!(sha256.len(), 64, "SHA-256 hex string is exactly 64 chars");
    assert!(
        sha256.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "SHA-256 must be lowercase hex; got: {sha256}",
    );
}

#[test]
fn layer_map_sha256_distinct_for_distinct_data() {
    let entries = [
        make_dex_entry("base:classes.dex", 0xAA),
        make_dex_entry("base:classes2.dex", 0xBB),
    ];
    let response = build_apk_info_response(
        ApkInfoContext { path: "/test.apk", package: None, version_name: None, hbc_present: false, dex_count: 2, native_lib_abis: vec![], dex_entries: &entries, signer_summary: vec![], signer_summary_status: "ok", },
        &[],
    );

    let layer_map = response
        .get("layer_map")
        .and_then(|v| v.as_array())
        .expect("layer_map present");

    let sha0 = layer_map[0].get("sha256").and_then(|v| v.as_str()).unwrap_or("");
    let sha1 = layer_map[1].get("sha256").and_then(|v| v.as_str()).unwrap_or("");
    assert_ne!(sha0, sha1, "distinct DEX content must produce distinct SHA-256 values");
}

#[test]
fn layer_map_empty_for_no_dex_entries() {
    // Non-APK inputs (raw HBC, raw DEX) pass an empty slice.
    let response = build_apk_info_response(
        ApkInfoContext { path: "/raw.hbc", package: None, version_name: None, hbc_present: true, dex_count: 0, native_lib_abis: vec![], dex_entries: &[], signer_summary: vec![], signer_summary_status: "ok", },
        &[],
    );

    let layer_map = response
        .get("layer_map")
        .and_then(|v| v.as_array())
        .expect("layer_map field present even when empty");
    assert!(
        layer_map.is_empty(),
        "layer_map must be [] when no DEX entries are provided",
    );
}

/// Integration test: parse the `apk_matrix/multidex` fixture APK via
/// `Apk::parse` and feed the resulting `dex` entries directly into
/// `build_apk_info_response` to assert the `layer_map` is populated.
///
/// The multidex fixture has `classes.dex`, `classes2.dex`, `classes3.dex`
/// (dex_count = 3, per the fixture README). The DEX files are synthetic
/// minimal headers — sufficient for APK-container parse but not for full
/// `DexFile::parse` (which validates the endian tag). We bypass
/// `CrossLayerContext` and call `build_apk_info_response` directly with
/// the raw `DexEntry` slice, which is exactly the production call path
/// used by `apk_info()`.
#[test]
fn apk_info_layer_map_multidex_fixture() {
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../target/tmp/apk_matrix/multidex/input.apk");

    if !fixture.exists() {
        // Fixture is generated by droidsaw-apk tests. Skip if not yet built.
        eprintln!("skipping: multidex fixture not found at {}", fixture.display());
        return;
    }

    let apk = droidsaw_apk::Apk::parse(&fixture).expect("Apk::parse multidex fixture");

    // Build the response directly from the parsed DEX entries — same call
    // path as `apk_info()` internally.
    let response = build_apk_info_response(
        ApkInfoContext {
            path: &apk.path,
            package: None,
            version_name: None,
            hbc_present: false,
            dex_count: apk.dex.len(),
            native_lib_abis: vec![],
            dex_entries: &apk.dex,
            signer_summary: vec![], signer_summary_status: "ok",
        },
        &[],
    );

    let layer_map = response
        .get("layer_map")
        .and_then(|v| v.as_array())
        .expect("layer_map present");

    assert!(
        layer_map.len() >= 2,
        "multidex fixture should produce ≥ 2 layer_map entries; got {}",
        layer_map.len(),
    );

    // Every entry must have layer_id, entry, size_bytes, sha256.
    for (i, entry) in layer_map.iter().enumerate() {
        let layer_id = entry.get("layer_id").and_then(|v| v.as_str())
            .unwrap_or_else(|| panic!("layer_map[{i}] missing layer_id"));
        let entry_name = entry.get("entry").and_then(|v| v.as_str())
            .unwrap_or_else(|| panic!("layer_map[{i}] missing entry"));
        let size_bytes = entry.get("size_bytes").and_then(|v| v.as_u64())
            .unwrap_or_else(|| panic!("layer_map[{i}] missing size_bytes"));
        let sha256 = entry.get("sha256").and_then(|v| v.as_str())
            .unwrap_or_else(|| panic!("layer_map[{i}] missing sha256"));

        // layer_id is dex{i+1}
        assert_eq!(
            layer_id,
            format!("dex{}", i + 1),
            "layer_map[{i}] layer_id mismatch",
        );
        // entry name ends in .dex
        assert!(
            entry_name.ends_with(".dex"),
            "layer_map[{i}] entry name should end in .dex; got {entry_name:?}",
        );
        // size > 0
        assert!(size_bytes > 0, "layer_map[{i}] size_bytes must be > 0");
        // sha256 is 64 lowercase hex chars
        assert_eq!(sha256.len(), 64, "layer_map[{i}] sha256 must be 64 chars");
        assert!(
            sha256.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
            "layer_map[{i}] sha256 must be lowercase hex",
        );
    }
}
