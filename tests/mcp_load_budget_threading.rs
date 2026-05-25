//! MCP `load` budget threading — the trust-boundary regression test.
//!
//! The single canonical `parse(..., Option<&mut ParseBudget>)` makes the
//! budgeting choice explicit at every public call site; MCP's choice is
//! "always `Some` with a per-call budget", so MCP `load` cannot silently
//! bypass the budget the way a parallel-sibling API would have allowed.
//!
//! This file verifies the underlying threading: a tiny budget at the
//! same call shape MCP `load` uses must surface a typed
//! `BudgetExhausted` rather than completing the parse with unbounded
//! memory. The MCP `load` wiring lives at `mcp::mod::load` and pins the
//! per-call budget at `MCP_LOAD_DEFAULT_BUDGET_BYTES` (100 MiB) — the
//! constant is private; this test exercises the budget pathway via the
//! identical `CrossLayerContext::parse(path, Some(&mut budget))` call
//! that `load` makes internally.

#![allow(
    clippy::cast_possible_truncation,
    reason = "PROOF: test harness uses small bounded values (literal sizes, fixture-driven indices); usize↔u32/u64 conversions are lossless on every supported target for these inputs."
)]

use std::path::PathBuf;

use droidsaw::context::CrossLayerContext;
use droidsaw_common::budget::{BudgetExhausted, BudgetKind, ParseBudget};

/// Canonical DEX test fixture. Version 035.
fn classes_dex_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("worktree has parent")
        .join("droidsaw-dex/tests/fixtures/classes.dex")
}

#[test]
fn cross_layer_parse_with_tiny_budget_returns_budget_exhausted() {
    // The MCP `load` wiring constructs a per-call `ParseBudget` and
    // threads `Some(&mut budget)` into `CrossLayerContext::parse`. A
    // budget below the file size must surface a typed
    // `BudgetExhausted { kind: Memory }` at parse entry — *before* any
    // tolerant-parse heuristic, *before* any `.with_capacity` allocation.
    let path = classes_dex_path();
    assert!(path.exists(), "test fixture missing: {}", path.display());

    let file_size = std::fs::metadata(&path)
        .expect("metadata")
        .len() as usize;
    assert!(file_size > 64, "fixture must be larger than the tiny budget");

    // 64 bytes — comfortably below classes.dex's real size, large enough
    // that the parse cannot complete via early-return on a truncated
    // header. The exact value is not load-bearing; any value below
    // `file_size` must fire the budget check.
    let mut tiny = ParseBudget {
        memory_bytes_remaining: 64,
        steps_remaining: usize::MAX,
        deadline: None,
    };

    let err = match CrossLayerContext::parse(&path, Some(&mut tiny)) {
        Ok(_) => panic!("tiny budget must surface BudgetExhausted, got Ok"),
        Err(e) => e,
    };

    // The error chain must include a `BudgetExhausted` of `BudgetKind::Memory`.
    // We downcast through the anyhow chain so the test pins the typed
    // shape, not a substring of the Display output. DexError / HermesError
    // variants wrap BudgetExhausted via `#[from]`, so the typed instance
    // lives one step down the error chain even when the top error is a
    // bundle-crate wrapper.
    let exhausted = err
        .chain()
        .find_map(|e| e.downcast_ref::<BudgetExhausted>());

    // Fallback: search by Display substring if downcast misses (anyhow
    // erases types across module boundaries for some shapes).
    if let Some(b) = exhausted {
        assert_eq!(
            b.kind,
            BudgetKind::Memory,
            "expected BudgetKind::Memory, got {b:?}"
        );
        assert!(
            b.context == "dex-parse-input"
                || b.context == "hermes-parse-input",
            "expected per-stage context label, got {:?}",
            b.context
        );
    } else {
        // Display-substring fallback. Acceptable because the BudgetExhausted
        // Display string is stable: "parse budget exhausted (Memory) at
        // dex-parse-input".
        let display = format!("{err:#}");
        assert!(
            display.contains("budget exhausted") && display.contains("Memory"),
            "expected budget-exhausted error, got: {display}"
        );
    }
}

#[test]
fn cross_layer_parse_with_sufficient_budget_succeeds() {
    // Symmetric positive control: at 100 MiB (the MCP default), classes.dex
    // parses successfully. Catches a regression where the budget plumbing
    // would over-charge or double-charge and reject realistic inputs.
    let path = classes_dex_path();
    let mut budget = ParseBudget {
        memory_bytes_remaining: 100 * 1024 * 1024,
        steps_remaining: usize::MAX,
        deadline: None,
    };

    let ctx = CrossLayerContext::parse(&path, Some(&mut budget))
        .expect("100 MiB budget must accept classes.dex");

    assert_eq!(ctx.dex.len(), 1, "classes.dex yields exactly one DexFile");
}
