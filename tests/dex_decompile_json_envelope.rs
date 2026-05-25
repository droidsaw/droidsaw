//! Coverage for the DEX JSON-envelope path of `commands::decompile`.
//!
//! `commands::decompile(ctx, None, false, true)` on DEX input produces
//! a `{functions, findings, _meta}` envelope where every `functions[i]`
//! entry represents one DEX class:
//! `{layer: "dex<n>", function_id: <class_idx>, name: <descriptor>,
//! source: <Java text>}`. This test pins that shape on the canonical
//! classes.dex fixture so accidental drift (envelope rename, layer-
//! prefix change, per-class vs per-method shift) is caught at the
//! top-binary boundary.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::Command;

use droidsaw::context::CrossLayerContext;
use serde_json::Value;

fn classes_dex_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("worktree has parent")
        .join("droidsaw-dex/tests/fixtures/classes.dex")
}

fn multi_dex_apk_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("worktree has parent")
        .join("droidsaw-bench/probe/crosstaint_rn.apk")
}

fn droidsaw_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_droidsaw"))
}

#[test]
fn dex_decompile_returns_per_class_envelope() {
    let path = classes_dex_path();
    let ctx = CrossLayerContext::parse(&path, None).expect("classes.dex parses");
    let class_count = ctx.dex[0].class_defs.len();
    assert!(class_count >= 1, "classes.dex must have at least one class");

    let value = droidsaw::commands::decompile(&ctx, None, false, true)
        .expect("DEX JSON envelope must succeed on well-formed DEX");

    let obj = value.as_object().expect("envelope is a JSON object");
    let functions = obj
        .get("functions")
        .and_then(Value::as_array)
        .expect("envelope has `functions` array");
    assert!(
        obj.contains_key("findings"),
        "envelope carries `findings` for HBC/DEX parity"
    );
    assert!(obj.contains_key("_meta"), "envelope carries `_meta` block");

    assert_eq!(
        functions.len(),
        class_count,
        "one envelope entry per class_def (no shadow rows in this fixture); got {} entries for {class_count} classes",
        functions.len()
    );

    for (idx, entry) in functions.iter().enumerate() {
        let e = entry.as_object().expect("entry is a JSON object");
        assert_eq!(
            e.get("layer").and_then(Value::as_str),
            Some("dex1"),
            "layer field must be `dex1` for single-DEX fixture; entry {idx}"
        );
        let fid = e
            .get("function_id")
            .and_then(Value::as_u64)
            .expect("function_id is u32-as-u64");
        assert!(
            fid <= u64::from(u32::MAX),
            "function_id fits in u32 (it is class_idx.0); entry {idx} got {fid}"
        );
        let name = e
            .get("name")
            .and_then(Value::as_str)
            .expect("name is a string");
        assert!(
            !name.is_empty(),
            "descriptor name non-empty (classes.dex has no anonymous class_idx OOB rows); entry {idx}"
        );
        let source = e
            .get("source")
            .and_then(Value::as_str)
            .expect("source is a string");
        assert!(
            !source.is_empty(),
            "Java source non-empty for entry {idx} (descriptor {name:?})"
        );
    }
}

#[test]
fn dex_decompile_envelope_enumerates_every_dex_layer() {
    // crosstaint_rn.apk carries classes.dex + classes2.dex. The new
    // top-binary DEX branch iterates `ctx.dex.iter().enumerate()`, so
    // both DEX layers must contribute entries; the brief mandates
    // "no silent drop on classes2.dex, classes3.dex, etc."
    let apk = multi_dex_apk_path();
    if !apk.exists() {
        // Bench probe APK is in-tree but conceivably absent in slim
        // checkouts; skip rather than fail so the suite stays robust
        // without it.
        eprintln!("skipping multi-DEX test: {} not present", apk.display());
        return;
    }
    let ctx = CrossLayerContext::parse(&apk, None).expect("crosstaint_rn.apk parses");
    assert!(
        ctx.dex.len() >= 2,
        "fixture must carry at least 2 DEX layers; got {}",
        ctx.dex.len()
    );

    let value = droidsaw::commands::decompile(&ctx, None, false, true)
        .expect("DEX JSON envelope must succeed on multi-DEX APK");
    let functions = value
        .get("functions")
        .and_then(Value::as_array)
        .expect("envelope has `functions` array");

    let layers: BTreeSet<&str> = functions
        .iter()
        .filter_map(|e| e.get("layer").and_then(Value::as_str))
        .collect();

    for i in 0..ctx.dex.len() {
        let expected = format!("dex{}", i + 1);
        assert!(
            layers.contains(expected.as_str()),
            "layer {expected} missing from envelope; observed layers: {layers:?}"
        );
    }
}

#[test]
fn cli_decompile_all_out_dir_writes_layout_tree() {
    // End-to-end: `droidsaw decompile --all --out <tmp> <dex>` routes
    // through `bulk_emit_to_dir`. Asserts the layout tree shape:
    // per-DEX subdir under `dex/`, meta.json with canonical counts at
    // root, strings/ per layer. Distinct from the JSON-envelope branch
    // (no --out) which returns `{functions, findings, _meta}`.
    let tmp = tempfile::tempdir().expect("tempdir");
    let bin = droidsaw_bin();
    let output = Command::new(&bin)
        .args(["decompile", "--all", "--out"])
        .arg(tmp.path())
        .arg(classes_dex_path())
        .output()
        .expect("droidsaw decompile invocation");

    // Subprocess can write to a non-empty tempdir on some systems
    // (when tempdir created with files). Ensure success.
    assert!(
        output.status.success(),
        "`droidsaw decompile --all --out <tmp> <dex>` failed: stdout={:?} stderr={:?}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    // .java files under the per-DEX subdir (dex/classes/sources/).
    let sources_root = tmp.path().join("dex").join("classes").join("sources");
    let java_count = walkdir::WalkDir::new(&sources_root)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_type().is_file()
                && e.path().extension().and_then(|x| x.to_str()) == Some("java")
        })
        .count();
    assert!(
        java_count >= 1,
        "expected ≥1 .java under {}; got {java_count}",
        sources_root.display()
    );

    // meta.json present at root; canonical counts agree with .java file count.
    let meta_path = tmp.path().join("meta.json");
    assert!(meta_path.is_file(), "meta.json missing at root");
    let meta_text = std::fs::read_to_string(&meta_path).expect("read meta.json");
    let meta: Value = serde_json::from_str(&meta_text).expect("parse meta.json");
    let canonical = meta
        .pointer("/layers/dex/totals/classes_emitted")
        .and_then(Value::as_u64)
        .expect("meta.layers.dex.totals.classes_emitted");
    assert_eq!(
        canonical as usize, java_count,
        "canonical classes_emitted ({canonical}) must equal .java file count ({java_count}); double-counting bug"
    );

    // Stdout summary === meta.json content (printed by bulk_emit caller).
    let stdout = String::from_utf8(output.stdout).expect("stdout is UTF-8");
    assert!(
        stdout.contains("\"schema_version\""),
        "stdout must echo meta.json; got {stdout:?}"
    );
    assert!(
        !stdout.contains("\"functions\":"),
        "--out path must not emit envelope `functions` array; got {stdout:?}"
    );
}
