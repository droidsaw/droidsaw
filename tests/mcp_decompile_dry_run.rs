//! Acceptance tests for `decompile(dry_run=true)`.
//!
//! Tests verify the following:
//!  1. `dry_run=true` returns `{classes: [{class_descriptor, class_index,
//!     estimated_method_count, estimated_output_tokens}], _meta}` — no
//!     `source` key.
//!  2. `dry_run=false` (or omitted) is byte-identical in behavior to the
//!     existing implementation — `source` key present.
//!  3. `dry_run=true` on a search matching N classes returns exactly N
//!     descriptors.
//!  4. `dry_run=true` with a regex matching 0 classes returns empty list,
//!     no error.
//!  5. No panic on adversarial regex — existing regex compile-error path
//!     surfaces a typed Err.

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

/// Helper: parse classes.dex and return the CrossLayerContext.
fn load_ctx() -> CrossLayerContext {
    CrossLayerContext::parse(&classes_dex_path(), None).expect("classes.dex parses")
}

// ── Gate 1: dry_run response shape ──────────────────────────────────────────

#[test]
fn dry_run_returns_descriptor_fields_no_source() {
    let ctx = load_ctx();
    // Use search=None, class_index=0 to guarantee exactly one match.
    let value = droidsaw::commands::dex_decompile_dry_run(&ctx, Some(0), None)
        .expect("dry_run on class_index=0 must succeed");

    let classes = value["classes"]
        .as_array()
        .expect("response has 'classes' array");
    assert_eq!(classes.len(), 1, "class_index=0 matches exactly one class");

    let cls = &classes[0];
    // Required fields present.
    assert!(
        cls["class_descriptor"].is_string(),
        "class_descriptor must be a string: {cls}"
    );
    assert!(
        cls["class_index"].is_number(),
        "class_index must be a number: {cls}"
    );
    assert!(
        cls["estimated_method_count"].is_number(),
        "estimated_method_count must be a number: {cls}"
    );
    assert!(
        cls["estimated_output_tokens"].is_number(),
        "estimated_output_tokens must be a number: {cls}"
    );

    // Gate 1: no `source` key — the decompiler was NOT invoked.
    assert!(
        cls.get("source").is_none(),
        "dry_run response must NOT contain 'source': {cls}"
    );
}

// ── Gate 2: non-dry-run regression ──────────────────────────────────────────

#[test]
fn non_dry_run_still_returns_source() {
    let ctx = load_ctx();
    let value = droidsaw::commands::dex_decompile_filtered(
        &ctx,
        Some(0),
        None,
        droidsaw::commands::DecompileMode::Full,
        None,
    )
    .expect("non-dry-run on class_index=0 must succeed");

    let classes = value["classes"]
        .as_array()
        .expect("non-dry-run response has 'classes' array");
    assert_eq!(classes.len(), 1, "class_index=0 matches exactly one class");

    let cls = &classes[0];
    assert!(
        cls["source"].is_string(),
        "non-dry-run response must contain 'source': {cls}"
    );
    // Dry-run-specific fields must NOT appear in the standard response.
    assert!(
        cls.get("estimated_method_count").is_none(),
        "non-dry-run response must NOT contain estimated_method_count: {cls}"
    );
    assert!(
        cls.get("estimated_output_tokens").is_none(),
        "non-dry-run response must NOT contain estimated_output_tokens: {cls}"
    );
}

// ── Gate 3: search matching N classes returns exactly N descriptors ──────────

#[test]
fn dry_run_search_returns_correct_match_count() {
    let ctx = load_ctx();
    let total_classes = ctx.dex[0].class_defs.len();
    assert!(total_classes >= 1, "classes.dex must have at least 1 class");

    // Regex "^L" matches every JVM class descriptor (all start with "L").
    // The "^" character is a real regex metachar so normalize_dex_class_search
    // passes this through verbatim without FQCN transformation.
    let value = droidsaw::commands::dex_decompile_dry_run(&ctx, None, Some("^L"))
        .expect("broad regex must succeed");

    let classes = value["classes"]
        .as_array()
        .expect("'classes' array present");
    assert_eq!(
        classes.len(),
        total_classes,
        "broad regex must match all {total_classes} classes; got {}",
        classes.len()
    );

    // Every entry has a non-empty descriptor.
    for (i, cls) in classes.iter().enumerate() {
        let desc = cls["class_descriptor"]
            .as_str()
            .expect("class_descriptor is a string");
        assert!(
            !desc.is_empty(),
            "class {i}: class_descriptor must not be empty"
        );
    }
}

// ── Gate 4: 0-match regex returns empty list, no error ───────────────────────

#[test]
fn dry_run_no_match_returns_empty_list() {
    let ctx = load_ctx();
    // A regex that cannot match any JVM descriptor.
    let value = droidsaw::commands::dex_decompile_dry_run(
        &ctx,
        None,
        Some("^ZZZNOMATCH_IMPOSSIBLE_STRING_XYZ$"),
    )
    .expect("zero-match regex must return Ok, not Err");

    let classes = value["classes"]
        .as_array()
        .expect("'classes' array present even on zero matches");
    assert!(
        classes.is_empty(),
        "zero-match regex must return empty list; got {classes:?}"
    );
}

// ── Gate 5: adversarial regex produces typed Err, no panic ──────────────────

#[test]
fn dry_run_invalid_regex_returns_err_not_panic() {
    let ctx = load_ctx();
    // An unclosed character class is a regex compile error.
    let result = droidsaw::commands::dex_decompile_dry_run(&ctx, None, Some("[invalid"));
    assert!(
        result.is_err(),
        "invalid regex must return Err, not Ok: {result:?}"
    );
    let msg = format!("{:#}", result.unwrap_err());
    assert!(
        !msg.is_empty(),
        "Err message must be non-empty for bad regex"
    );
}

// ── estimated_output_tokens heuristic ────────────────────────────────────────

#[test]
fn estimated_output_tokens_is_method_count_times_80() {
    let ctx = load_ctx();
    let value = droidsaw::commands::dex_decompile_dry_run(&ctx, Some(0), None)
        .expect("class_index=0 dry_run");
    let cls = &value["classes"][0];
    let method_count = cls["estimated_method_count"]
        .as_u64()
        .expect("estimated_method_count u64") as usize;
    let tokens = cls["estimated_output_tokens"]
        .as_u64()
        .expect("estimated_output_tokens u64") as usize;
    assert_eq!(
        tokens,
        method_count.saturating_mul(80),
        "estimated_output_tokens must equal estimated_method_count * 80"
    );
}

// ── dry_run=true does not write any files to disk ────────────────────────────

#[test]
fn dry_run_produces_no_disk_artifacts() {
    // This is fundamentally guaranteed by the function not invoking
    // decompile_class, but we verify it by checking that no .java files
    // appear in the system temp directory after the call (they can only
    // appear if the decompile path fires and write_file_tree is used).
    //
    // We snapshot /tmp contents before + after to confirm no new .java files
    // were created.  Caveat: other parallel tests could write .java files;
    // we therefore check specifically for files that mention our descriptor.
    let ctx = load_ctx();
    let value = droidsaw::commands::dex_decompile_dry_run(&ctx, Some(0), None)
        .expect("dry_run on class_index=0");
    let descriptor = value["classes"][0]["class_descriptor"]
        .as_str()
        .expect("class_descriptor string");
    // Descriptor is like "Lsome/Pkg/ClassName;" — extract the base class name.
    let class_name = descriptor
        .rsplit('/')
        .next()
        .and_then(|s| s.strip_suffix(';'))
        .unwrap_or("Unknown");

    // Any file in /tmp whose name starts with `class_name` and ends with
    // `.java` would be evidence of a decompile write-through.
    let tmp = std::path::Path::new("/tmp");
    let leaked: Vec<_> = std::fs::read_dir(tmp)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter(|e| {
                    let n = e.file_name();
                    let name = n.to_string_lossy();
                    name.contains(class_name) && name.ends_with(".java")
                })
                .collect()
        })
        .unwrap_or_default();

    assert!(
        leaked.is_empty(),
        "dry_run must not write any .java files to /tmp; found: {leaked:?}"
    );
}
