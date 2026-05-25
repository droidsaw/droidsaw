//! Regression for the cross-crate perimeter gap on shadowed-class-def
//! iteration and finding surfacing (identified at `commands/mod.rs:2181`
//! `dex_decompile_all`).
//!
//! The library-side `classes_to_decompile` helper shadow-gates
//! duplicate-class_idx rows. The top binary's `dex_decompile_all`
//! iterates `&dex.class_defs` directly — without a paired gate, an
//! attacker DEX with duplicate class_idx produces TWO decompiled
//! bodies per duplicated class while `class_def_for_type` resolves
//! only one. This regression asserts the shadow gate at the top-binary
//! site emits exactly one `// ==class ...==` marker per unique
//! class_idx, matching the canonical first-wins resolution.

use std::path::PathBuf;

use droidsaw::context::CrossLayerContext;

fn duplicate_class_def_seed() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("worktree has parent")
        .join("droidsaw-dex/fuzz/seeds/fuzz_parser/duplicate_class_def.dex")
}

#[test]
fn dex_decompile_all_emits_one_marker_per_unique_class_idx() {
    let path = duplicate_class_def_seed();
    assert!(
        path.exists(),
        "duplicate-class_def fuzz seed must exist at expected path: {}",
        path.display()
    );

    let ctx = CrossLayerContext::parse(&path, None).expect("duplicate-class_def seed parses as DEX");
    let dex = &ctx.dex[0];
    let raw_class_defs_len = dex.class_defs.len();
    let unique_class_idx_count = {
        use std::collections::BTreeSet;
        let mut seen: BTreeSet<u32> = BTreeSet::new();
        for cd in &dex.class_defs {
            seen.insert(cd.class_idx.0);
        }
        seen.len()
    };
    assert!(
        unique_class_idx_count < raw_class_defs_len,
        "fuzz seed must carry at least one duplicate class_idx; got {unique_class_idx_count} unique vs {raw_class_defs_len} total"
    );

    let mut buf: Vec<u8> = Vec::new();
    droidsaw::commands::dex_decompile_all(&ctx, &mut buf, None)
        .expect("dex_decompile_all must succeed on duplicate-class_def seed");

    let text = String::from_utf8(buf).expect("decompile output is UTF-8");
    let marker_count = text.matches("// ==class ").count();
    assert_eq!(
        marker_count, unique_class_idx_count,
        "shadow gate must emit one marker per UNIQUE class_idx, not per raw class_defs row; \
         got {marker_count} markers, expected {unique_class_idx_count} (raw class_defs.len()={raw_class_defs_len})"
    );
}
