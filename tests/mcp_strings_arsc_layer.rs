//! Regression test for `strings` MCP / CLI handler surfacing
//! `resources.arsc` global string pool entries.
//!
//! Acceptance gates:
//!   1. `strings(search="<arsc-only-substring>")` returns matches from
//!      the arsc string pool. Previous behavior: no results, even when
//!      the substring lived in arsc — the analyst trusted the tool and
//!      missed real findings.
//!   2. `layer:arsc` filter restricts results to arsc-sourced strings.
//!   3. Per-result `layer` field correctly reports `"arsc"` for
//!      arsc-sourced matches.
//!   4. `min_length` / `limit` / regex `search` continue to work on the
//!      arsc layer, mirroring dex / hbc / native behavior.
//!
//! Test plan: build a `CrossLayerContext` whose `apk.resources` is a
//! synthetic `ResourceTable` with hand-seeded `global_strings`. Pin the
//! arsc layer's behavior without needing a real resources.arsc fixture
//! — the upstream arsc parser is already exercised by
//! `droidsaw-apk/tests/adversarial.rs` and the per-parser fuzz target.

use droidsaw::commands::strings;
use droidsaw::context::CrossLayerContext;
use droidsaw_apk::resources::ResourceTable;
use droidsaw_apk::Apk;
use serde_json::Value;

fn make_ctx_with_arsc_strings(pool: Vec<String>) -> CrossLayerContext {
    let mut rt = ResourceTable::default();
    rt.global_strings = pool;
    let mut apk = Apk::empty_for_testing();
    apk.resources = Some(rt);
    CrossLayerContext {
        path: "synthetic.apk".to_string(),
        apk: Some(apk),
        hbc: None,
        hbc_parse_error: None,
        dex: Vec::new(),
        dex_direct_bytes: None,
        loaded_split_names: Vec::new(),
        hermes_findings: Vec::new(),
        permissive_recovery: droidsaw_apk::PermissiveRecoveryOpts::default(),
    }
}

fn run(
    ctx: &CrossLayerContext,
    search: Option<&str>,
    layer: Option<&str>,
    min_length: Option<usize>,
    limit: Option<usize>,
) -> Value {
    strings(ctx, search, min_length, limit, layer).expect("strings command should succeed")
}

fn entries(v: &Value) -> &[Value] {
    v["strings"].as_array().expect("strings array on response").as_slice()
}

// ── basic surfacing ──────────────────────────────────────────────────

#[test]
fn arsc_strings_are_searchable_without_layer_filter() {
    let pool = vec![
        "https://api.example.com/login".to_string(),
        "https://api.chase.szip/auth".to_string(),
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig".to_string(),
    ];
    let ctx = make_ctx_with_arsc_strings(pool);

    let resp = run(&ctx, Some("chase.szip"), None, None, None);
    let rows = entries(&resp);
    assert_eq!(rows.len(), 1, "should surface the chase.szip URL: {resp}");
    assert_eq!(
        rows[0]["layer"].as_str(),
        Some("arsc"),
        "arsc layer label expected; got {}",
        rows[0],
    );
    assert!(rows[0]["value"]
        .as_str()
        .unwrap()
        .contains("chase.szip"));
}

#[test]
fn arsc_layer_filter_restricts_to_arsc_pool() {
    let pool = vec![
        "value_one".to_string(),
        "value_two".to_string(),
        "value_three".to_string(),
    ];
    let ctx = make_ctx_with_arsc_strings(pool);

    let resp = run(&ctx, None, Some("arsc"), None, None);
    let rows = entries(&resp);
    assert_eq!(rows.len(), 3, "all three arsc strings surface");
    for row in rows {
        assert_eq!(row["layer"].as_str(), Some("arsc"));
    }
}

#[test]
fn non_arsc_layer_filter_excludes_arsc_strings() {
    let pool = vec!["arsc_only_value".to_string()];
    let ctx = make_ctx_with_arsc_strings(pool);

    let resp = run(&ctx, Some("arsc_only"), Some("native"), None, None);
    let rows = entries(&resp);
    assert!(
        rows.is_empty(),
        "layer=native should NOT surface arsc strings; got {}",
        resp,
    );
}

// ── parameter parity with other layers ───────────────────────────────

#[test]
fn arsc_min_length_filter_honored() {
    let pool = vec![
        "x".to_string(),
        "abcde".to_string(),
        "long enough string".to_string(),
    ];
    let ctx = make_ctx_with_arsc_strings(pool);

    let resp = run(&ctx, None, Some("arsc"), Some(5), None);
    let rows = entries(&resp);
    assert_eq!(rows.len(), 2, "1-char + 5-char + 18-char with min_length=5 ⇒ 2 rows");
    for row in rows {
        let len = row["length"].as_u64().unwrap();
        assert!(len >= 5, "min_length floor must apply: {row}");
    }
}

#[test]
fn arsc_limit_caps_emission_and_marks_truncated() {
    let pool: Vec<String> = (0..100).map(|i| format!("entry_{i:03}")).collect();
    let ctx = make_ctx_with_arsc_strings(pool);

    let resp = run(&ctx, None, Some("arsc"), None, Some(10));
    let rows = entries(&resp);
    assert_eq!(rows.len(), 10, "limit caps emitted rows");
    assert_eq!(
        resp["_meta"]["truncated"].as_bool(),
        Some(true),
        "truncated flag should fire on limit cutoff: {resp}",
    );
}

#[test]
fn arsc_search_regex_filters_pool() {
    let pool = vec![
        "https://example.com".to_string(),
        "https://api.example.com".to_string(),
        "config.timeout_ms".to_string(),
    ];
    let ctx = make_ctx_with_arsc_strings(pool);

    let resp = run(&ctx, Some(r"^https://api\."), Some("arsc"), None, None);
    let rows = entries(&resp);
    assert_eq!(rows.len(), 1);
    assert!(rows[0]["value"].as_str().unwrap().contains("api.example.com"));
}

#[test]
fn empty_arsc_pool_is_well_behaved() {
    let ctx = make_ctx_with_arsc_strings(Vec::new());
    let resp = run(&ctx, Some("anything"), Some("arsc"), None, None);
    let rows = entries(&resp);
    assert!(rows.is_empty(), "empty pool ⇒ no rows; got {resp}");
}

#[test]
fn no_arsc_in_apk_does_not_emit_arsc_rows() {
    // `apk.resources` is None — the legacy code path. The arsc branch
    // must silently emit nothing rather than panic on `None`.
    let mut apk = Apk::empty_for_testing();
    apk.resources = None;
    let ctx = CrossLayerContext {
        path: "no-arsc.apk".to_string(),
        apk: Some(apk),
        hbc: None,
        hbc_parse_error: None,
        dex: Vec::new(),
        dex_direct_bytes: None,
        loaded_split_names: Vec::new(),
        hermes_findings: Vec::new(),
        permissive_recovery: droidsaw_apk::PermissiveRecoveryOpts::default(),
    };
    let resp = run(&ctx, None, Some("arsc"), None, None);
    assert!(entries(&resp).is_empty(), "no arsc ⇒ no rows");
}
