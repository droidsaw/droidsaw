//! Integration assertion for the 3-hop chain extension to
//! `extract_native_modules_chain`. Currently `#[ignore]`-gated because
//! the canonical `crosstaint_rn.apk` fixture exercises BOTH this fix
//! AND a separate closure-captured-taint-sourcing gap; the composite
//! only fires once BOTH ship. This is a specific regression test for
//! the HBC visitor's closure taint propagation.
//!
//! **The empirical shape** (Phase 0.5, verified via `droidsaw hbc
//! disassemble` on `crosstaint_rn.apk` function 4920 `onSubmit`):
//!
//! ```text
//! 0  GetEnvironment       r0 1             ; r0 = env at depth 1
//! 3  LoadFromEnvironment  r0 r0 2          ; r0 = env[2]  (wrapper object)
//! 7  GetById              r0 r0 1 3336     ; r0 = r0."NativeModules"     ← hop 3
//! 13 GetById              r2 r0 2 4478     ; r2 = r0."CrosstaintModule"  ← hop 2
//! 19 GetByIdShort         r1 r2 3 153      ; r1 = r2."exec"              ← hop 1
//! 24 GetEnvironment       r0 0
//! 27 LoadFromEnvironment  r0 r0 0          ; r0 = env[0]  → userInput
//! 31 Call2                r0 r1 r2 r0      ; r1.call(r2, r0)
//! ```
//!
//! Three `GetById` hops THIS fix accepts (middle hop's resolved string
//! is `"NativeModules"`). But `r0` at the Call2's arg position is
//! loaded via `LoadFromEnvironment` from an env slot, not from a
//! `LoadParam` — and `propagate_to_fixed_point` does not seed
//! env-loaded values as taint. The visitor's `emit_bridge_sinks` skips
//! the call site at `first_source = None` BEFORE reaching the
//! back-walk, so this fix in isolation cannot make a composite emit on
//! this fixture. The follow-up `hbc-visitor-closure-captured-taint`
//! addresses the missing taint-sourcing half.
//!
//! Keep this test as documentation of the eventual contract: once both
//! gaps close, remove the `#[ignore]` and the test asserts the
//! single-composite shape.

use std::path::PathBuf;

use droidsaw::commands;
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
#[ignore = "blocked on hbc-visitor-closure-captured-taint follow-up — the canonical fixture's userInput arrives via LoadFromEnvironment, not a function parameter, so the visitor's first_source = None gate fires before the 3-hop back-walk can run"]
fn crosstaint_rn_emits_exactly_one_cross_layer_composite() {
    let apk_path = probe_apk();
    if !apk_path.exists() {
        eprintln!("SKIP: probe APK not found at {}", apk_path.display());
        return;
    }

    let ctx = CrossLayerContext::parse(&apk_path, None)
        .expect("probe APK parses into CrossLayerContext");

    let findings = commands::collect_findings(&ctx, 4.0)
        .expect("collect_findings succeeds on probe APK");

    let composites: Vec<_> = findings
        .iter()
        .filter(|f| f.id.as_str() == "CROSS_LAYER_TAINT_FLOW")
        .collect();

    assert_eq!(
        composites.len(),
        1,
        "exactly one CROSS_LAYER_TAINT_FLOW composite expected on crosstaint_rn.apk; \
         got {}. Without the 3-hop chain accept-on-NativeModules check in \
         extract_native_modules_chain, the canonical Metro bundler shape \
         (3 GetById hops with middle hop \"NativeModules\") rejects at the \
         terminal-hop gauge and zero composites emit.",
        composites.len(),
    );

    // Drill into the composite's typed payload via Finding.extra JSON.
    // Symmetric with composite_to_finding's serde_json::to_string emit
    // at commands/mod.rs::composite_to_finding.
    use droidsaw_common::cross_layer_taint::CrossLayerTaintFinding;
    use droidsaw_dex::ids::MethodIdx;

    let c = composites[0];
    let extra = c.extra.as_deref().expect("composite Finding.extra populated");
    let payload: CrossLayerTaintFinding<MethodIdx> = serde_json::from_str(extra)
        .expect("Finding.extra round-trips as CrossLayerTaintFinding<MethodIdx>");

    assert_eq!(
        payload.bridge.js_module.as_str(),
        "CrosstaintModule",
        "composite's bridge.js_module must be CrosstaintModule (the only \
         @ReactModule(name=...) class in the probe APK's RN bridge code)",
    );
    assert_eq!(
        payload.bridge.js_method.as_str(),
        "exec",
        "composite's bridge.js_method must be exec (the only @ReactMethod \
         on CrosstaintModule)",
    );
}
