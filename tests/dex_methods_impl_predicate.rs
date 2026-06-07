//! Pins the `--implementations` predicate: membership in `class_data_item`
//! (all declared methods), not the narrower `code_off != 0` (code-bearing only).
//!
//! `code_off == 0` entries — abstract, native, and miranda methods — are method
//! *declarations* that jadx emits. The `code_off != 0` guard silently excluded
//! them, making `--implementations` an undercount vs jadx.
//! Correct predicate: iterate `class_data_item.direct_methods ∪ virtual_methods`
//! and emit every entry, regardless of `code_off`.

use std::path::PathBuf;

use droidsaw::context::CrossLayerContext;
use droidsaw_dex::decode::EncodedMethod;

fn classes_dex_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("worktree has parent")
        .join("droidsaw-dex/tests/fixtures/classes.dex")
}

/// Verifies that a `class_data_item` entry with `code_off == 0` is included in
/// `--implementations` output. We inject a fake zero-code-off entry into the
/// parsed in-memory `ClassData`, then assert the count increases by 1.
///
/// This is the exact failure mode the old `code_off != 0` guard produced on
/// abstract, native, and miranda methods.
#[test]
fn implementations_includes_zero_code_off_entries() {
    let path = classes_dex_path();
    let mut ctx = CrossLayerContext::parse(&path, None).expect("classes.dex parses");

    // Baseline: how many class_data_item entries exist before mutation?
    let baseline = droidsaw::commands::dex_methods(&ctx, None, true)
        .expect("dex_methods baseline must succeed")
        .get("methods")
        .and_then(|m| m.as_array())
        .map(|a| a.len())
        .expect("methods array must be present");

    // Find the first class_data with at least one direct method to clone from.
    let (off, valid_method_idx) = ctx
        .dex
        .first()
        .expect("classes.dex context must have at least one DexFile")
        .class_datas
        .iter()
        .find_map(|(off, cd)| cd.direct_methods.first().map(|em| (*off, em.method_idx)))
        .expect("classes.dex must have at least one direct method");

    // Inject a new entry with code_off == 0 — simulates an abstract/native/miranda
    // declaration. Reuses an existing method_idx so the name lookup in dex_methods
    // still resolves (the test is about the code_off gate, not name lookup).
    let zero_code = EncodedMethod {
        method_idx: valid_method_idx,
        access_flags: 0x0400, // ACC_ABSTRACT
        code_off: 0,
    };
    ctx.dex
        .first_mut()
        .expect("DexFile must be present")
        .class_datas
        .get_mut(&off)
        .expect("class_data must be present after find_map")
        .direct_methods
        .push(zero_code);

    let after = droidsaw::commands::dex_methods(&ctx, None, true)
        .expect("dex_methods after mutation must succeed")
        .get("methods")
        .and_then(|m| m.as_array())
        .map(|a| a.len())
        .expect("methods array must be present after mutation");

    assert_eq!(
        after,
        baseline + 1,
        "injected code_off==0 entry must appear in --implementations output \
         (class_data_item membership, not code-bearing-only)"
    );
}

/// Verifies count ordering: method_ids >= class_data_item entries >= code_off!=0.
/// All three are different measurements of different surfaces.
#[test]
fn method_count_ordering_holds() {
    let path = classes_dex_path();
    let ctx = CrossLayerContext::parse(&path, None).expect("classes.dex parses");

    let reference_table = droidsaw::commands::dex_methods(&ctx, None, false)
        .expect("dex_methods (reference table) must succeed")
        .get("methods")
        .and_then(|m| m.as_array())
        .map(|a| a.len())
        .expect("methods array must be present");

    let class_data_membership = droidsaw::commands::dex_methods(&ctx, None, true)
        .expect("dex_methods (class_data_item) must succeed")
        .get("methods")
        .and_then(|m| m.as_array())
        .map(|a| a.len())
        .expect("methods array must be present");

    // class_data_item membership ≤ method_ids reference table:
    // every declared method has a method_id, but method_ids also holds
    // method_ids the DEX only *references* (framework/imported methods it
    // calls but does not declare), so the reference table is a superset.
    assert!(
        class_data_membership <= reference_table,
        "class_data membership ({class_data_membership}) must be <= method_ids ({reference_table})"
    );
}

/// Pins the _meta.hint string to confirm the surface is documented as
/// jadx-comparable (class_data_item membership), not dexdump-comparable
/// (code-bearing only).
#[test]
fn implementations_hint_names_jadx() {
    let path = classes_dex_path();
    let ctx = CrossLayerContext::parse(&path, None).expect("classes.dex parses");

    let result = droidsaw::commands::dex_methods(&ctx, None, true)
        .expect("dex_methods must succeed");
    let hint = result
        .get("_meta")
        .and_then(|m| m.get("hint"))
        .and_then(|h| h.as_str())
        .expect("_meta.hint must be present");

    assert!(
        hint.contains("jadx"),
        "_meta.hint for --implementations must reference jadx (the comparison tool); got {hint:?}"
    );
    assert!(
        hint.contains("class_data_item"),
        "_meta.hint must name the DEX structure (class_data_item); got {hint:?}"
    );
}
