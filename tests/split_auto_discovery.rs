// SPDX-License-Identifier: BSD-3-Clause

//! Integration tests for split APK auto-discovery.
//!
//! Acceptance gates exercised here:
//!   1. `discover_splits` returns split paths from a directory containing a
//!      `split_config.*.apk` sibling.
//!   2. `parse_with_splits` loads base + split and reports split names via
//!      `CrossLayerContext::loaded_split_names`.
//!   3. `commands::info` surfaces split names in the JSON output.
//!   4. `--no-auto-splits` (modelled as `no_auto_splits: true`) skips
//!      discovery and leaves `loaded_split_names` empty.
//!   5. `discover_splits` caps at MAX_SPLITS (64) on an adversarial
//!      directory.

use std::io::Write as _;
use std::path::Path;

use droidsaw::context::CrossLayerContext;
use droidsaw_apk::split;

// ─── helpers ──────────────────────────────────────────────────────────────────

/// Write a minimal valid APK (ZIP with a single `resources.arsc` entry)
/// to `path`.  The APK's resource table has zero packages — enough for
/// `Apk::parse` to succeed without an AndroidManifest.
fn write_minimal_apk(path: &Path) {
    let f = std::fs::File::create(path).expect("create apk");
    let mut zw = zip::ZipWriter::new(f);
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Stored);
    zw.start_file("resources.arsc", opts).expect("start_file");
    // Valid 12-byte ResTable header: type=0x0002, header_size=12, total_size=12,
    // package_count=0.
    let mut arsc = Vec::<u8>::new();
    arsc.extend_from_slice(&0x0002_u16.to_le_bytes());
    arsc.extend_from_slice(&12_u16.to_le_bytes());
    arsc.extend_from_slice(&12_u32.to_le_bytes());
    arsc.extend_from_slice(&0_u32.to_le_bytes());
    zw.write_all(&arsc).expect("write arsc");
    zw.finish().expect("finish zip");
}

// ─── tests ─────────────────────────────────────────────────────────────────

#[test]
fn discover_splits_finds_sibling_apks() {
    let dir = tempfile::tempdir().expect("tempdir");

    let base = dir.path().join("base.apk");
    let split1 = dir.path().join("split_config.arm64_v8a.apk");
    let split2 = dir.path().join("split_config.en.apk");

    write_minimal_apk(&base);
    write_minimal_apk(&split1);
    write_minimal_apk(&split2);

    let mut splits = split::discover_splits(&base).expect("discover_splits");
    splits.sort();

    assert_eq!(splits.len(), 2, "expected 2 splits, got {}", splits.len());
    assert!(
        splits.iter().any(|p| p == &split1),
        "arm64_v8a split must be discovered"
    );
    assert!(
        splits.iter().any(|p| p == &split2),
        "en split must be discovered"
    );
    assert!(
        !splits.iter().any(|p| p == &base),
        "base APK must not appear in splits list"
    );
}

#[test]
fn parse_with_splits_loads_split_and_records_names() {
    let dir = tempfile::tempdir().expect("tempdir");
    let base = dir.path().join("base.apk");
    let split = dir.path().join("split_config.arm64_v8a.apk");

    write_minimal_apk(&base);
    write_minimal_apk(&split);

    let mut budget = droidsaw_common::budget::ParseBudget {
        memory_bytes_remaining: droidsaw_common::budget::DEFAULT_BUDGET_MEM_BYTES,
        steps_remaining: usize::MAX,
        deadline: None,
    };

    let ctx = CrossLayerContext::parse_with_splits(&base, false, Some(&mut budget))
        .expect("parse_with_splits must succeed");

    assert_eq!(
        ctx.loaded_split_names.len(),
        1,
        "expected 1 split name, got {:?}",
        ctx.loaded_split_names
    );
    assert_eq!(
        ctx.loaded_split_names.first().map(|s| s.as_str()),
        Some("split_config.arm64_v8a"),
        "split name must be the stem of the APK filename"
    );
    assert!(
        ctx.apk.is_some(),
        "APK must be parsed when splits are present"
    );
}

#[test]
fn info_surfaces_loaded_splits() {
    let dir = tempfile::tempdir().expect("tempdir");
    let base = dir.path().join("base.apk");
    let split = dir.path().join("split_config.arm64_v8a.apk");

    write_minimal_apk(&base);
    write_minimal_apk(&split);

    let mut budget = droidsaw_common::budget::ParseBudget {
        memory_bytes_remaining: droidsaw_common::budget::DEFAULT_BUDGET_MEM_BYTES,
        steps_remaining: usize::MAX,
        deadline: None,
    };

    let ctx = CrossLayerContext::parse_with_splits(&base, false, Some(&mut budget))
        .expect("parse_with_splits must succeed");

    let info_json = droidsaw::commands::info(&ctx).expect("info must succeed");

    let loaded = info_json
        .get("info")
        .and_then(|i| i.get("loaded_splits"))
        .and_then(|v| v.as_array())
        .expect("info.loaded_splits must be present");

    assert_eq!(
        loaded.len(),
        1,
        "loaded_splits must list 1 split, got {loaded:?}"
    );
    assert_eq!(
        loaded.first().and_then(|v| v.as_str()),
        Some("split_config.arm64_v8a"),
        "split name must match filename stem"
    );
}

#[test]
fn no_auto_splits_skips_discovery() {
    let dir = tempfile::tempdir().expect("tempdir");
    let base = dir.path().join("base.apk");
    let split = dir.path().join("split_config.arm64_v8a.apk");

    write_minimal_apk(&base);
    write_minimal_apk(&split);

    let mut budget = droidsaw_common::budget::ParseBudget {
        memory_bytes_remaining: droidsaw_common::budget::DEFAULT_BUDGET_MEM_BYTES,
        steps_remaining: usize::MAX,
        deadline: None,
    };

    // no_auto_splits = true → discovery must be skipped.
    let ctx = CrossLayerContext::parse_with_splits(&base, true, Some(&mut budget))
        .expect("parse must succeed with no_auto_splits=true");

    assert!(
        ctx.loaded_split_names.is_empty(),
        "no_auto_splits=true must produce empty loaded_split_names; got {:?}",
        ctx.loaded_split_names
    );
}

#[test]
fn parse_with_splits_no_splits_in_dir_is_clean() {
    // When no sibling splits exist, loaded_split_names is empty and parse
    // succeeds on the base APK alone.
    let dir = tempfile::tempdir().expect("tempdir");
    let base = dir.path().join("base.apk");
    write_minimal_apk(&base);

    let mut budget = droidsaw_common::budget::ParseBudget {
        memory_bytes_remaining: droidsaw_common::budget::DEFAULT_BUDGET_MEM_BYTES,
        steps_remaining: usize::MAX,
        deadline: None,
    };

    let ctx = CrossLayerContext::parse_with_splits(&base, false, Some(&mut budget))
        .expect("parse must succeed when no splits are present");

    assert!(
        ctx.loaded_split_names.is_empty(),
        "no sibling splits → loaded_split_names must be empty"
    );
    assert!(
        ctx.apk.is_some(),
        "base APK must still parse when no splits are present"
    );
}

#[test]
fn discover_splits_caps_at_max_splits() {
    let dir = tempfile::tempdir().expect("tempdir");
    let base = dir.path().join("base.apk");
    write_minimal_apk(&base);

    // Create MAX_SPLITS + 5 split files.
    for i in 0..split::MAX_SPLITS.saturating_add(5) {
        let p = dir.path().join(format!("split_config.abi{i:04}.apk"));
        // These don't need to be valid APKs — discovery just checks filenames.
        std::fs::write(&p, b"PK").expect("write split");
    }

    let splits = split::discover_splits(&base).expect("discover_splits");
    assert_eq!(
        splits.len(),
        split::MAX_SPLITS,
        "discover_splits must cap at MAX_SPLITS"
    );
}

#[test]
fn split_name_derives_stem_from_path() {
    // split_name is used to build the loaded_split_names list.
    assert_eq!(
        split::split_name(Path::new("/dir/split_config.arm64_v8a.apk")),
        "split_config.arm64_v8a"
    );
    assert_eq!(
        split::split_name(Path::new("com.example.feature.apk")),
        "com.example.feature"
    );
}
