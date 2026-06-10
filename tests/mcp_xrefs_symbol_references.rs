//! Regression test for `mcp__droidsaw__xrefs` symbol-reference coverage.
//!
//! Without the guard the handler iterated only `Xrefs::string_to_methods`, so
//! `xrefs(search="BaseDexClassLoader")` returned 0 on real APKs that
//! reference the class via `new-instance` / `invoke-virtual` rather than
//! via a `const-string` load. Acceptance gates:
//!
//! 1. `xrefs(search=<type-descriptor-fragment>)` surfaces methods that
//!    reference the type via type-pool opcodes
//!    (`new-instance` / `check-cast` / `instance-of` / `new-array` /
//!    `filled-new-array[/range]` / `const-class`).
//!
//! 2. `xrefs(search=<method-name>)` surfaces callers via any `invoke-*`
//!    opcode.
//!
//! 3. Empty search pattern → typed `Err`, no panic.
//!
//! 4. Oversized pattern (> 4 KiB) → typed `Err`, no panic, no hang.
//!
//! 5. String-literal results are unchanged on the existing fixture.
//!
//! The fixture is `droidsaw-dex/tests/fixtures/classes.dex` — the same
//! minimal DEX used by upstream parser tests. The test exercises the
//! production `commands::xrefs` entry point against a `CrossLayerContext`
//! built directly from the parsed DEX + raw bytes (no APK wrapper).

use droidsaw::commands::xrefs;
use droidsaw::context::CrossLayerContext;
use droidsaw_dex::DexFile;
use serde_json::Value;
use std::path::PathBuf;

fn fixture_dex_bytes() -> Vec<u8> {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.pop();
    p.push("droidsaw-dex/tests/fixtures/classes.dex");
    std::fs::read(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()))
}

fn ctx_from_dex(bytes: Vec<u8>) -> CrossLayerContext {
    let dex = DexFile::parse(&bytes, None).expect("parse classes.dex");
    CrossLayerContext {
        path: "fixture.dex".into(),
        apk: None,
        hbc: None,
        hbc_parse_error: None,
        dex: vec![dex],
        dex_direct_bytes: Some(bytes),
        loaded_split_names: Vec::new(),
        hermes_findings: Vec::new(),
        permissive_recovery: droidsaw_apk::PermissiveRecoveryOpts::default(),
    }
}

fn entries(v: &Value) -> Vec<&Value> {
    v["xrefs"].as_array().expect("xrefs array").iter().collect()
}

fn entries_with_kind<'a>(v: &'a Value, kind: &str) -> Vec<&'a Value> {
    entries(v)
        .into_iter()
        .filter(|e| e["kind"].as_str() == Some(kind))
        .collect()
}

// ── adversarial gates ───────────────────────────────────────────────

#[test]
fn empty_search_pattern_returns_typed_err_not_panic() {
    let ctx = ctx_from_dex(fixture_dex_bytes());
    let result = xrefs(&ctx, Some(""), None);
    let err = result.expect_err("empty pattern must be rejected");
    assert!(
        err.to_string().contains("non-empty"),
        "error must explain non-empty requirement; got {err:?}",
    );
}

#[test]
fn oversized_search_pattern_returns_typed_err_no_hang() {
    // A 5 KiB pattern (above the 4 KiB cap) must be rejected fast.
    // `regex` crate's own DFA cap is ~10 MB so even without our cap
    // pathological patterns *compile* in bounded time; the cap is
    // there as a defence-in-depth bound on the MCP attack surface.
    let pat = "a".repeat(5000);
    let ctx = ctx_from_dex(fixture_dex_bytes());
    let result = xrefs(&ctx, Some(&pat), None);
    let err = result.expect_err("oversized pattern must be rejected");
    assert!(
        err.to_string().contains("exceeds cap"),
        "error must mention length cap; got {err:?}",
    );
}

#[test]
fn pattern_exactly_at_cap_is_accepted() {
    // 4096 chars (exactly XREFS_PATTERN_MAX_BYTES) is fine; 4097 is not.
    let pat = "z".repeat(4096);
    let ctx = ctx_from_dex(fixture_dex_bytes());
    let v = xrefs(&ctx, Some(&pat), Some(1)).expect("at-cap pattern must compile");
    // Whether it matches anything is irrelevant — we're asserting it
    // doesn't fail the length check.
    assert!(v["xrefs"].is_array());
}

#[test]
fn invalid_regex_returns_compile_err() {
    let ctx = ctx_from_dex(fixture_dex_bytes());
    // Unterminated capture group: forces `regex::Regex::new` to fail
    // before any xref iteration, exercising the `?` on Regex::new.
    let result = xrefs(&ctx, Some("(unterminated"), None);
    assert!(result.is_err(), "invalid regex must error, not silently return");
}

// ── symbol-ref coverage ─────────────────────────────────────────────

#[test]
fn no_search_returns_all_layers_with_kind_tags() {
    // Sanity: every entry carries a `kind` field, no entry is bare.
    // Without the guard the schema had no `kind`; this pins that downstream
    // consumers reading `entry["kind"]` always see a string.
    let ctx = ctx_from_dex(fixture_dex_bytes());
    let v = xrefs(&ctx, None, Some(1000)).expect("no-filter xrefs");
    for e in entries(&v) {
        let k = e["kind"].as_str().expect("kind is a string");
        assert!(
            matches!(k, "string" | "type" | "method"),
            "kind must be one of {{string, type, method}}; got {k:?}",
        );
    }
}

#[test]
fn type_descriptors_surface_as_kind_type_entries() {
    // The fixture contains class_defs and at least one new-instance /
    // const-class / cast — every non-trivial DEX has at least one. The
    // type_xrefs map is therefore non-empty and our handler must emit
    // `kind="type"` entries.
    let ctx = ctx_from_dex(fixture_dex_bytes());
    let v = xrefs(&ctx, None, Some(1000)).expect("xrefs without filter");
    let type_entries = entries_with_kind(&v, "type");
    if type_entries.is_empty() {
        // Some hand-rolled tiny fixtures may legitimately lack type
        // opcodes. Treat as soft-skip with a message so a regression
        // is still visible in test logs without flipping the assertion.
        eprintln!("note: fixture has no type_xrefs (no allocation/cast opcodes)");
        return;
    }
    let first = type_entries[0];
    let desc = first["string"].as_str().expect("type descriptor");
    assert!(
        desc.starts_with('L') || desc.starts_with('['),
        "type descriptor must be a DEX type string (L… or […); got {desc:?}",
    );
    let methods = first["functions"].as_array().expect("methods");
    assert!(!methods.is_empty(), "type entry must list ≥1 method");
}

#[test]
fn invoke_targets_surface_as_kind_method_entries() {
    let ctx = ctx_from_dex(fixture_dex_bytes());
    let v = xrefs(&ctx, None, Some(1000)).expect("xrefs without filter");
    let method_entries = entries_with_kind(&v, "method");
    if method_entries.is_empty() {
        eprintln!("note: fixture has no callers_of edges (no invoke-* opcodes)");
        return;
    }
    let first = method_entries[0];
    let triple = first["string"].as_str().expect("method triple");
    // Canonical shape: class->name+proto where proto is parenthesised.
    assert!(
        triple.contains("->") && triple.contains('('),
        "method entry `string` must be class->name+proto; got {triple:?}",
    );
    let callers = first["functions"].as_array().expect("callers");
    assert!(!callers.is_empty(), "method entry must list ≥1 caller");
}

#[test]
fn search_against_type_descriptor_substring_hits_type_kind() {
    // Take whatever type descriptor the fixture exposes and search for
    // a substring of it; assert the result includes the originating
    // type entry with kind=type.
    let ctx = ctx_from_dex(fixture_dex_bytes());
    let all = xrefs(&ctx, None, Some(1000)).expect("baseline");
    let type_entries = entries_with_kind(&all, "type");
    let Some(needle_full) = type_entries
        .first()
        .and_then(|e| e["string"].as_str().map(|s| s.to_string()))
    else {
        eprintln!("note: no type entries; skipping substring-match test");
        return;
    };
    // Strip `L` prefix and `;` suffix to get the canonical class name
    // segment — the form an analyst types ("BaseDexClassLoader" not
    // "Ldalvik/system/BaseDexClassLoader;").
    let needle = needle_full
        .trim_start_matches('L')
        .trim_end_matches(';');
    // Some array descriptors won't simplify; in that case use the raw
    // descriptor as-is.
    let pat = if needle.is_empty() { needle_full.as_str() } else { needle };
    let v = xrefs(&ctx, Some(&regex::escape(pat)), Some(1000))
        .expect("substring search");
    let hits = entries_with_kind(&v, "type");
    assert!(
        !hits.is_empty(),
        "regex(search) of substring {pat:?} must return ≥1 type entry; \
         got {} entries total",
        entries(&v).len(),
    );
}

// ── string-literal regression ───────────────────────────────────────

/// Probe (one-shot) — prints kind composition on the fixture so the
/// count-stable test below can be baked with the right numbers. Marked
/// `#[ignore]` so it doesn't run in the normal suite; run with
/// `cargo test --test mcp_xrefs_symbol_references _probe -- --ignored --nocapture`
/// when the fixture changes.
#[test]
#[ignore]
fn _probe_kind_composition() {
    let ctx = ctx_from_dex(fixture_dex_bytes());
    let v = xrefs(&ctx, None, Some(100_000)).unwrap();
    let arr = v["xrefs"].as_array().unwrap();
    let mut s = 0;
    let mut t = 0;
    let mut m = 0;
    for e in arr {
        match e["kind"].as_str().unwrap() {
            "string" => s += 1,
            "type" => t += 1,
            "method" => m += 1,
            _ => {}
        }
    }
    eprintln!("string={s} type={t} method={m} total={}", arr.len());
}

/// Count-stable: pins the kind composition of the fixture so a future
/// refactor that accidentally re-tags entries (e.g. moves a string xref
/// into the type bucket, or double-counts an invoke target) trips the
/// assertion loudly. If the fixture is deliberately regenerated, run
/// `_probe_kind_composition` (ignored test) to read the new numbers,
/// then update the constants below.
#[test]
fn kind_composition_on_fixture_is_stable() {
    let ctx = ctx_from_dex(fixture_dex_bytes());
    let v = xrefs(&ctx, None, Some(100_000)).unwrap();
    let mut s = 0;
    let mut t = 0;
    let mut m = 0;
    for e in entries(&v) {
        match e["kind"].as_str().unwrap() {
            "string" => s += 1,
            "type" => t += 1,
            "method" => m += 1,
            _ => panic!("unknown kind"),
        }
    }
    assert_eq!(s, 1, "string-kind count drift");
    assert_eq!(t, 1, "type-kind count drift");
    assert_eq!(m, 5, "method-kind count drift");
}

#[test]
fn string_literal_kind_remains_in_output_post_extension() {
    // Without the guard every dex xref carried kind="string" implicitly. With the guard
    // string entries still appear with kind="string" — this test pins
    // that the new symbol-ref code paths didn't accidentally remove or
    // re-tag pre-existing string entries.
    let ctx = ctx_from_dex(fixture_dex_bytes());
    let v = xrefs(&ctx, None, Some(1000)).expect("xrefs without filter");
    let string_entries = entries_with_kind(&v, "string");
    if string_entries.is_empty() {
        eprintln!("note: fixture has no const-string opcodes");
        return;
    }
    // Schema: { layer, kind, string, functions }
    let first = string_entries[0];
    assert_eq!(first["kind"], "string");
    assert!(first["layer"].as_str().is_some(), "layer must be a string");
    assert!(first["string"].as_str().is_some(), "string field must be a string");
    assert!(
        first["functions"].as_array().is_some(),
        "functions must be an array",
    );
}
