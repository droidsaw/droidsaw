//! Regression test for `class_idx` OOB in `type_descriptors`.
//!
//! The guard at `commands/mod.rs` replaces `.unwrap_or_default()` with
//! `.ok_or_else(|| anyhow!("class_idx {} OOB in type_descriptors", ...))?`.
//! Without the guard, a malformed DEX could produce an empty descriptor `""`
//! and `dex_decompile_all` would emit a `.java` file at the root of
//! `--out <dir>` or clobber a previous output.
//!
//! The DEX parser rejects out-of-bounds `class_idx` at parse time
//! (`droidsaw-dex/src/parser.rs:496` → `DexError::IndexOob`), so a raw DEX
//! byte fixture isn't viable — the attacker shape would fail during parse,
//! not inside `dex_decompile_all`. This test instead parses a real DEX and
//! tampers with the in-memory `ClassDefItem` to simulate the future
//! regression shape: someone loosens parser validation, or a non-parser
//! path constructs a `DexFile` directly.

#![allow(
    clippy::cast_possible_truncation,
    reason = "PROOF: test harness uses small bounded values (literal sizes, fixture-driven indices); usize↔u32/u64 conversions are lossless on every supported target for these inputs."
)]

use std::path::PathBuf;

use droidsaw::context::CrossLayerContext;

fn classes_dex_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("worktree has parent")
        .join("droidsaw-dex/tests/fixtures/classes.dex")
}

#[test]
fn dex_decompile_all_errs_on_class_idx_oob() {
    let path = classes_dex_path();
    let mut ctx = CrossLayerContext::parse(&path, None).expect("classes.dex parses");
    assert!(
        !ctx.dex[0].class_defs.is_empty(),
        "classes.dex must have at least one class_def"
    );

    // Bypass the parser's invariant by mutating post-parse. u32::MAX is
    // safely past any realistic type_descriptors length on a small fixture.
    let oob = (ctx.dex[0].type_descriptors.len() as u32).saturating_add(1000);
    ctx.dex[0].class_defs[0].class_idx.0 = oob;

    let mut buf: Vec<u8> = Vec::new();
    let err = droidsaw::commands::dex_decompile_all(&ctx, &mut buf, None)
        .expect_err("OOB class_idx must produce Err, not Ok(\"\")");

    let msg = format!("{err:#}");
    assert!(
        msg.contains(&format!("class_idx {oob} OOB in type_descriptors")),
        "err must match the ok_or_else shape; got {msg:?}"
    );
    assert!(
        buf.is_empty(),
        "no partial output must be written before the Err propagates"
    );

    // Golden: classify() routes this through the envelope instead of silently
    // becoming Ok(""). Falls through message heuristics, so Internal is the
    // expected class today; the key invariant is non-Ok, not the specific
    // class.
    let class = droidsaw::error::classify(&err);
    assert_eq!(
        class,
        droidsaw::error::ErrorClass::Internal,
        "OOB class_idx routes through classify(); got {class:?}"
    );
}
