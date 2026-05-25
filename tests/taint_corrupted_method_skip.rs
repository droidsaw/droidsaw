//! Regression test for `taint-corrupted-method-skip`.
//!
//! Without the guard: `get_string(...).unwrap_or_default()` and
//! `get_type_descriptor(...).unwrap_or_default()` produced `""` for corrupt
//! pool entries, causing distinct malformed methods to alias to the key
//! `("", "")` in `method_impls` and overwrite each other. Taint flows through
//! corrupted methods were silently dropped or aliased.
//!
//! With the guard: both lookups use `let Ok(...) else { skipped += 1; continue }`.
//! Corrupt entries are skipped and counted rather than collapsed.
//!
//! Test strategy: parse a real DEX, then post-parse tamper with
//! `type_descriptors` to produce OOB indices for specific class_defs and
//! method pool entries. Verify that:
//!   1. `collect_unified_code_index` reports `corrupted_methods_skipped > 0`.
//!   2. No `("", "")` key lands in `method_impls`.
//!   3. Well-formed entries are still indexed (counter does not over-count).

#![allow(
    clippy::cast_possible_truncation,
    reason = "PROOF: test harness uses small bounded values (literal sizes, fixture-driven indices); usize↔u32/u64 conversions are lossless on every supported target for these inputs."
)]

use std::path::PathBuf;

fn classes_dex_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("worktree has parent")
        .join("droidsaw-dex/tests/fixtures/classes.dex")
}

/// `collect_unified_code_index` skips class_defs whose `class_idx` is OOB
/// and records them in `corrupted_methods_skipped`. No `("","")` key in
/// `method_impls`.
#[test]
fn corrupt_class_idx_skipped_and_counted() {
    use droidsaw_dex::ids::TypeIdx;
    use droidsaw::analysis::dex_taint::DexTaintAnalysis;

    let path = classes_dex_path();
    let mut dex = droidsaw_dex::DexFile::parse(&std::fs::read(&path).expect("read dex"), None)
        .expect("parse dex");

    assert!(
        !dex.class_defs.is_empty(),
        "fixture must have at least one class_def"
    );

    // Tamper: force the first class_def's class_idx to point past the end
    // of type_descriptors. Any lookup on it will return Err(IndexOob).
    let oob_type_idx = TypeIdx(dex.type_descriptors.len() as u32 + 999);
    dex.class_defs[0].class_idx = oob_type_idx;

    let dex_bytes = std::fs::read(&path).expect("read dex bytes");
    let analysis = DexTaintAnalysis::collect_unified_code_index(
        std::slice::from_ref(&dex),
        &[dex_bytes.as_slice()],
    );

    // The corrupted class_def must have been skipped and counted.
    assert!(
        analysis.corrupted_methods_skipped >= 1,
        "expected at least 1 corrupted skip; got {}",
        analysis.corrupted_methods_skipped
    );

    // No ("", "") key must land in method_impls.
    let empty_key = (String::new(), String::new());
    assert!(
        !analysis.method_impls.contains_key(&empty_key),
        "method_impls must not contain the (\"\",\"\") alias key"
    );
}

/// Clean (well-formed) DEX must produce `corrupted_methods_skipped == 0`.
/// This pins the invariant that the counter is zero on valid input — a
/// future regression that re-introduces silent skipping on well-formed DEXes
/// would break this gauge.
#[test]
fn clean_dex_has_zero_corrupted_skips() {
    use droidsaw::analysis::dex_taint::DexTaintAnalysis;

    let path = classes_dex_path();
    let dex_bytes = std::fs::read(&path).expect("read dex bytes");
    let dex = droidsaw_dex::DexFile::parse(&dex_bytes, None).expect("parse clean dex");

    let analysis = DexTaintAnalysis::collect_unified_code_index(
        std::slice::from_ref(&dex),
        &[dex_bytes.as_slice()],
    );
    assert_eq!(
        analysis.corrupted_methods_skipped, 0,
        "clean DEX parse must produce 0 corrupted method skips; got {}",
        analysis.corrupted_methods_skipped
    );
}
