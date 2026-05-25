//! Integration assertion that the `BridgeResolver` widening
//! actually populates the new `mappings` precision channel against a
//! real APK with React Native bridge classes.
//!
//! Without this gauge a regression to `scan_react_module_annotations`
//! (e.g., a silent `continue` on every malformed element walk, or a
//! type-descriptor typo) ships undetected — the existing
//! `db_finding_xrefs_populated` integration only exercises the
//! `by_method` path through `bridge_targets`, which would still
//! populate even if the `mappings` channel were entirely broken.
//!
//! Rather than hand-roll a ~400-byte DEX with one
//! `@ReactModule(name="X")` class, this test reuses the in-tree
//! `crosstaint_rn.apk` probe + asserts the structural shape.

use std::path::PathBuf;

use droidsaw::analysis::bridge::BridgeResolver;
use droidsaw::context::CrossLayerContext;

fn probe_apk() -> PathBuf {
    let crate_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = crate_root.parent().expect("crate root has parent");
    workspace_root
        .join("droidsaw-bench")
        .join("probe")
        .join("crosstaint_rn.apk")
}

#[test]
fn bridge_resolver_populates_by_method_on_probe_apk() {
    let apk_path = probe_apk();
    if !apk_path.exists() {
        eprintln!("SKIP: probe APK not found at {}", apk_path.display());
        return;
    }

    let ctx = CrossLayerContext::parse(&apk_path, None)
        .expect("probe APK parses into CrossLayerContext");
    let bridge = BridgeResolver::resolve(&ctx);

    // The probe APK ships React Native bridge classes carrying
    // @ReactMethod — by_method must be non-empty. If it ever IS empty,
    // either the probe was rebuilt without bridge code (re-check the
    // fixture) or `find_annotated_methods(REACT_METHOD_ANN)` regressed.
    assert!(
        !bridge.by_method.is_empty(),
        "bridge.by_method must be non-empty on the crosstaint_rn probe — \
         every @ReactMethod-annotated method lands here. Empty = regression in \
         find_annotated_methods or in the probe fixture."
    );
}

#[test]
fn bridge_resolver_populates_mappings_on_probe_apk() {
    let apk_path = probe_apk();
    if !apk_path.exists() {
        eprintln!("SKIP: probe APK not found at {}", apk_path.display());
        return;
    }

    let ctx = CrossLayerContext::parse(&apk_path, None)
        .expect("probe APK parses into CrossLayerContext");
    let bridge = BridgeResolver::resolve(&ctx);

    // By design: any class carrying both `@ReactMethod`-decorated
    // methods AND class-level `@ReactModule(name="X")` produces
    // (JsBridgeKey, [(dex_idx, MethodIdx)]) entries in `mappings`.
    // The probe ships at least one such class; mappings.is_empty()
    // would indicate a silent regression in
    // `scan_react_module_annotations` (silent `continue` on malformed
    // element, wrong type descriptor, or the subsection_clean gate
    // refusing the whole DEX).
    //
    // If this test fails AND `by_method` is non-empty (the prior
    // test), the regression is specifically on the @ReactModule
    // class-level scan path, not on @ReactMethod method-level scan.
    assert!(
        !bridge.mappings.is_empty(),
        "bridge.mappings must be non-empty on the crosstaint_rn probe — \
         the probe's bridge class carries @ReactModule(name=X). Empty = regression \
         in scan_react_module_annotations or in REACT_MODULE_ANNS coverage."
    );

    // Tighter assertion: at least one JsBridgeKey resolves to a
    // non-empty Vec of (dex_idx, MethodIdx) targets — i.e., the join
    // between class_module_name + find_annotated_methods produces
    // composable bridge-edge entries, not just empty stubs.
    let any_target_resolved = bridge.mappings.values().any(|v| !v.is_empty());
    assert!(
        any_target_resolved,
        "at least one mappings entry must carry a non-empty \
         Vec<(dex_idx, MethodIdx)> — empty Vecs would mean the bridge join \
         silently failed even though both annotation walks succeeded."
    );
}
