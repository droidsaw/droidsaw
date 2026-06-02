#![no_main]

//! libFuzzer target for the three top-binary functions that parse a DEX
//! `class_data` item from untrusted bytes and have no direct fuzz target
//! otherwise. Each walks every `class_def → class_data → direct_methods +
//! virtual_methods`, gating shadowed (duplicate-`class_idx`) rows, and
//! calls `parse_class_data` on attacker-controlled `class_data_off`s:
//!
//! - `analysis::dex_taint::collect_native_methods` — collects ACC_NATIVE
//!   method indices.
//! - `analysis::dex_taint::DexTaintAnalysis::collect_unified_code_index` —
//!   builds the cross-DEX (class_desc, method_name) → code_off index +
//!   superclass hierarchy used by the interprocedural taint pass.
//! - `commands::frida::build_method_flags` (via the `#[doc(hidden)]`
//!   `__fuzz_build_method_flags` wrapper, which drops the private-keyed
//!   `BTreeMap<MethodKey, u32>` result) — the Frida-hook access-flags map.
//!
//! **Invariant (no-panic):** none of the three may panic on any input
//! where `DexFile::parse` succeeds. libFuzzer turns any panic into a crash
//! under the `panic = "abort"` workspace profile. The functions themselves
//! silently skip malformed `class_data` (`let-else continue` on
//! `parse_class_data` Err), so a well-formed-header DEX with a corrupt
//! `class_data_off` exercises the skip path; a duplicate-`class_idx` DEX
//! (see the seed) exercises the `class_def_is_shadowed` `continue` gate.
//!
//! The seed under `fuzz/seeds/fuzz_cross_layer_class_data/` is a synthetic
//! duplicate-`class_def` DEX so the shadow gate's `continue` is covered
//! from the first iteration.
//!
//! Recommended smoke run:
//!   cargo +nightly fuzz run fuzz_cross_layer_class_data -- -max_total_time=60

use libfuzzer_sys::fuzz_target;

use droidsaw::analysis::dex_taint::{collect_native_methods, DexTaintAnalysis};
use droidsaw::commands::__fuzz_build_method_flags;
use droidsaw_dex::DexFile;

fuzz_target!(|data: &[u8]| {
    // Parse the input as a DEX with no budget cap. On parse error, return
    // early: a malformed header is rejected by the parser, not the
    // class_data surface under test. The same `(data, None)` idiom the
    // sibling dex `fuzz_parser` target uses.
    let Ok(dex) = DexFile::parse(data, None) else {
        return;
    };

    // Driver 1: ACC_NATIVE method enumeration. Walks every non-shadowed
    // class_data; `let _ =` discards the BTreeSet — no-panic is the claim.
    let _ = collect_native_methods(&dex, data);

    // Driver 2: Frida access-flags map. The wrapper drops the
    // private-`MethodKey`-keyed map and returns `()`; reaching the full
    // class_data walk is what the target exercises.
    __fuzz_build_method_flags(&dex, data);

    // Driver 3: cross-DEX unified code index. `collect_unified_code_index`
    // is an associated fn on `DexTaintAnalysis` that returns a
    // `ClassAnalysis`. Single-DEX slice — the function is index-aligned
    // over `dex_files`/`dex_data`; a one-element slice covers the per-DEX
    // class_data walk + superclass hierarchy build without the multi-DEX
    // zip plumbing the production caller adds.
    let _ = DexTaintAnalysis::collect_unified_code_index(
        std::slice::from_ref(&dex),
        std::slice::from_ref(&data),
    );
});
