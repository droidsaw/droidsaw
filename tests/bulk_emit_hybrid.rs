//! Coverage for `bulk_emit_to_dir`: layout tree shape, meta.json schema,
//! no-double-count invariant, and refusal modes (--js/--out conflict,
//! non-empty dir without --overwrite).
//!
//! Hybrid coverage uses a synthetic `CrossLayerContext` constructed
//! in-process from the small in-tree DEX + HBC fixtures, so the test
//! runs in milliseconds and exercises the same code path the CLI does.

use std::path::PathBuf;
use std::process::Command;

use droidsaw::commands::bulk_emit_to_dir;
use droidsaw::context::CrossLayerContext;
use serde_json::Value;

fn classes_dex_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("worktree has parent")
        .join("droidsaw-dex/tests/fixtures/classes.dex")
}

fn minimal_hbc_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("worktree has parent")
        .join("droidsaw-hermes/fuzz/seeds/fuzz_emit_roundtrip_hbc/minimal_v96.hbc")
}

fn droidsaw_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_droidsaw"))
}

fn build_hybrid_ctx() -> CrossLayerContext {
    // Two parses, two CrossLayerContexts. Splice the HBC from the second
    // into the first to get a hybrid context without needing a real
    // hybrid APK on disk.
    let mut dex_ctx = CrossLayerContext::parse(&classes_dex_path(), None)
        .expect("parse classes.dex");
    let hbc_ctx = CrossLayerContext::parse(&minimal_hbc_path(), None)
        .expect("parse minimal_v96.hbc");
    dex_ctx.hbc = hbc_ctx.hbc;
    dex_ctx
}

#[test]
fn bulk_emit_hybrid_meta_invariants() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let out = tmp.path().join("emit");
    let ctx = build_hybrid_ctx();

    let meta = bulk_emit_to_dir(&ctx, &out, false, &classes_dex_path(), "test invocation".into())
        .expect("bulk_emit_to_dir succeeds on hybrid context");

    // ── Tree shape ──────────────────────────────────────────────────
    assert!(out.join("meta.json").is_file(), "meta.json missing at root");
    assert!(out.join("strings").is_dir(), "strings/ missing");
    assert!(out.join("dex").is_dir(), "dex/ missing on hybrid context");
    assert!(out.join("hbc").is_dir(), "hbc/ missing on hybrid context");

    // ── Schema basics ───────────────────────────────────────────────
    assert_eq!(
        meta.get("schema_version").and_then(Value::as_u64),
        Some(2),
        "schema_version pinned at 2 (added apk.manifest + apk.signing blocks)"
    );
    assert!(
        meta.pointer("/input/sha256").and_then(Value::as_str).is_some(),
        "input.sha256 missing"
    );

    // ── DEX layer + double-count invariant ──────────────────────────
    let dex_files = meta
        .pointer("/layers/dex/files")
        .and_then(Value::as_array)
        .expect("layers.dex.files array");
    assert!(!dex_files.is_empty(), "DEX layer empty");

    let canonical_classes = meta
        .pointer("/layers/dex/totals/classes_emitted")
        .and_then(Value::as_u64)
        .expect("totals.classes_emitted");
    let summed_per_dex: u64 = dex_files
        .iter()
        .filter_map(|f| f.pointer("/classes_emitted").and_then(Value::as_u64))
        .sum();
    assert_eq!(
        canonical_classes, summed_per_dex,
        "totals.classes_emitted ({canonical_classes}) must equal sum of per-DEX classes_emitted ({summed_per_dex}); canonical roll-up rule violated"
    );

    // Per-format files count must equal canonical (1:1 emission). Summing
    // formats would double-count; the schema forbids it.
    for (i, dex) in dex_files.iter().enumerate() {
        let canonical = dex
            .pointer("/classes_emitted")
            .and_then(Value::as_u64)
            .expect("files[i].classes_emitted");
        let formats = dex
            .pointer("/formats")
            .and_then(Value::as_object)
            .expect("files[i].formats object");
        for (fname, fmeta) in formats {
            let files_count = fmeta
                .get("files")
                .and_then(Value::as_u64)
                .unwrap_or_else(|| panic!("format {fname} on dex[{i}] missing files"));
            assert_eq!(
                files_count, canonical,
                "format `{fname}` on dex[{i}] emits {files_count} files but canonical classes_emitted is {canonical}; 1:1 invariant broken"
            );
        }
    }

    // ── HBC layer (present in hybrid context) ───────────────────────
    let hbc = meta.pointer("/layers/hbc").expect("layers.hbc present");
    let hbc_functions = hbc
        .pointer("/functions_emitted")
        .and_then(Value::as_u64)
        .expect("hbc.functions_emitted");
    let formats = hbc
        .pointer("/formats")
        .and_then(Value::as_object)
        .expect("hbc.formats object");
    for (fname, fmeta) in formats {
        let files_count = fmeta
            .get("files")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| panic!("hbc format {fname} missing files"));
        assert_eq!(
            files_count, hbc_functions,
            "hbc format `{fname}` emits {files_count} files but canonical functions_emitted is {hbc_functions}; 1:1 invariant broken"
        );
    }

    // ── Cross-check filesystem walk vs meta ─────────────────────────
    let fs_java: usize = walkdir::WalkDir::new(out.join("dex"))
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_type().is_file()
                && e.path().extension().and_then(|x| x.to_str()) == Some("java")
        })
        .count();
    assert_eq!(
        fs_java as u64, canonical_classes,
        "filesystem .java count ({fs_java}) must equal meta canonical classes_emitted ({canonical_classes})"
    );
    let fs_js: usize = walkdir::WalkDir::new(out.join("hbc"))
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_type().is_file()
                && e.path().extension().and_then(|x| x.to_str()) == Some("js")
        })
        .count();
    assert_eq!(
        fs_js as u64, hbc_functions,
        "filesystem .js count ({fs_js}) must equal meta functions_emitted ({hbc_functions})"
    );
}

#[test]
fn bulk_emit_refuses_nonempty_dir_without_overwrite() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let out = tmp.path().join("emit");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(out.join("squatter"), b"existing artifact").unwrap();

    let ctx = CrossLayerContext::parse(&classes_dex_path(), None).expect("parse");
    let err = bulk_emit_to_dir(&ctx, &out, false, &classes_dex_path(), "test".into())
        .expect_err("must bail on non-empty dir without --overwrite");
    let msg = format!("{err}");
    assert!(
        msg.contains("not empty") || msg.contains("--overwrite"),
        "error must mention non-empty + --overwrite; got {msg}"
    );
    assert!(out.join("squatter").is_file(), "squatter file must survive bail");
}

#[test]
fn bulk_emit_overwrite_permits_nonempty_dir() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let out = tmp.path().join("emit");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(out.join("prior"), b"prior").unwrap();

    let ctx = CrossLayerContext::parse(&classes_dex_path(), None).expect("parse");
    let meta = bulk_emit_to_dir(&ctx, &out, true, &classes_dex_path(), "test".into())
        .expect("overwrite=true must permit emit into non-empty dir");
    assert!(out.join("meta.json").is_file());
    assert!(out.join("prior").is_file(), "non-conflicting prior files preserved");
    assert!(
        meta.pointer("/layers/dex/totals/classes_emitted")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            > 0,
        "canonical classes_emitted should be > 0"
    );
}

#[test]
fn bulk_emit_cli_js_and_out_combo_bails() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let out = tmp.path().join("emit");
    let res = Command::new(droidsaw_bin())
        .args(["decompile", "--all", "--js", "--out"])
        .arg(&out)
        .arg(classes_dex_path())
        .output()
        .expect("droidsaw subprocess");
    let stdout = String::from_utf8_lossy(&res.stdout);
    assert!(
        stdout.contains("--js") && stdout.contains("--out"),
        "bail must mention the conflicting flags; got {stdout}"
    );
}
