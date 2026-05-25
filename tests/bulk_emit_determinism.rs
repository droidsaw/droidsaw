//! Byte-exact determinism gate for `bulk_emit_to_dir`.
//!
//! Two back-to-back invocations on the same input must produce
//! byte-identical output trees, modulo the meta.json fields that
//! are non-deterministic by design (timestamps, wall time, the
//! caller-supplied `command` and `input.path` strings).
//!
//! Why this matters: meta.json claims the output tree is
//! reproducibly-verifiable via per-file SHA-256. If file content
//! drifts between runs (e.g. HashMap iteration order leaking into
//! strings/*.txt), the SHAs in meta.json drift too and the
//! "ship-on-USB, peer reproduces" claim breaks.
//!
//! Covers both single-DEX and hybrid (DEX + HBC) input shapes.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use droidsaw::commands::bulk_emit_to_dir;
use droidsaw::context::CrossLayerContext;
use serde_json::Value;

fn classes_dex() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("worktree parent")
        .join("droidsaw-dex/tests/fixtures/classes.dex")
}

fn minimal_hbc() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("worktree parent")
        .join("droidsaw-hermes/fuzz/seeds/fuzz_emit_roundtrip_hbc/minimal_v96.hbc")
}

/// Walk `root` and return a sorted map: relative path → SHA-256 hex of
/// file content. Used as the canonical fingerprint of a tree for the
/// byte-equality check.
fn tree_fingerprint(root: &Path) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for entry in walkdir::WalkDir::new(root).sort_by_file_name() {
        let entry = entry.expect("walkdir entry");
        if !entry.file_type().is_file() {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(root)
            .expect("file under root")
            .to_string_lossy()
            .into_owned();
        let bytes = fs::read(entry.path()).expect("read file");
        let mut hasher = <sha2::Sha256 as sha2::Digest>::new();
        sha2::Digest::update(&mut hasher, &bytes);
        let digest = sha2::Digest::finalize(hasher);
        let mut hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{b:02x}");
        }
        out.insert(rel, hex);
    }
    out
}

/// Load meta.json and erase fields that are non-deterministic by design
/// (timestamps, wall time, the caller's command string, and the input
/// path which embeds a tmpdir name). Returns the redacted JSON for
/// equality comparison.
fn redact_meta(root: &Path) -> Value {
    let raw = fs::read_to_string(root.join("meta.json")).expect("read meta.json");
    let mut v: Value = serde_json::from_str(&raw).expect("parse meta.json");
    if let Some(obj) = v.as_object_mut() {
        obj.remove("started_at");
        obj.remove("completed_at");
        obj.remove("wall_seconds");
        obj.remove("command");
        if let Some(input) = obj.get_mut("input").and_then(Value::as_object_mut) {
            // input.path is the tmpdir-scoped input path; varies per run
            // even when the file content is identical. SHA + size are
            // the deterministic identity fields.
            input.remove("path");
        }
    }
    v
}

/// Run the same emit twice into separate dirs, return the two redacted
/// metas and tree fingerprints for comparison.
fn run_pair(ctx_factory: impl Fn() -> CrossLayerContext, label: &str) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let out_a = tmp.path().join("a");
    let out_b = tmp.path().join("b");
    let input_path = classes_dex(); // arbitrary stable path for meta.input

    let _ = bulk_emit_to_dir(
        &ctx_factory(),
        &out_a,
        false,
        &input_path,
        "determinism-test".to_string(),
    )
    .expect("emit A");
    let _ = bulk_emit_to_dir(
        &ctx_factory(),
        &out_b,
        false,
        &input_path,
        "determinism-test".to_string(),
    )
    .expect("emit B");

    // 1. Tree-level byte equality (every file's SHA matches).
    let fp_a = tree_fingerprint(&out_a);
    let fp_b = tree_fingerprint(&out_b);

    // Pull meta.json out of the tree-level compare — it carries
    // non-deterministic timestamp fields. Verify it separately via
    // redact_meta below.
    let mut fp_a_no_meta: BTreeMap<_, _> = fp_a
        .iter()
        .filter(|(k, _)| *k != "meta.json")
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let mut fp_b_no_meta: BTreeMap<_, _> = fp_b
        .iter()
        .filter(|(k, _)| *k != "meta.json")
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    if fp_a_no_meta != fp_b_no_meta {
        // Generate a diff summary for the failure message.
        let only_a: Vec<_> = fp_a_no_meta
            .keys()
            .filter(|k| !fp_b_no_meta.contains_key(*k))
            .collect();
        let only_b: Vec<_> = fp_b_no_meta
            .keys()
            .filter(|k| !fp_a_no_meta.contains_key(*k))
            .collect();
        let differing: Vec<_> = fp_a_no_meta
            .iter()
            .filter(|(k, va)| fp_b_no_meta.get(*k).is_some_and(|vb| vb != *va))
            .map(|(k, _)| k.clone())
            .collect();
        panic!(
            "[{label}] tree byte-equality FAILED:\n  files only in A: {only_a:?}\n  files only in B: {only_b:?}\n  files with differing content: {differing:?}"
        );
    }
    let _ = fp_a_no_meta.entry("ok".into()); // silence unused-mut
    let _ = fp_b_no_meta.entry("ok".into());

    // 2. meta.json equality after redaction. The redacted form is the
    // contract for "same input → same provenance fingerprint."
    let meta_a = redact_meta(&out_a);
    let meta_b = redact_meta(&out_b);
    if meta_a != meta_b {
        panic!(
            "[{label}] redacted meta.json byte-equality FAILED:\n  A: {}\n  B: {}",
            serde_json::to_string_pretty(&meta_a).unwrap_or_default(),
            serde_json::to_string_pretty(&meta_b).unwrap_or_default()
        );
    }
}

#[test]
fn bulk_emit_is_byte_deterministic_on_dex_only() {
    run_pair(
        || CrossLayerContext::parse(&classes_dex(), None).expect("parse DEX"),
        "dex-only",
    );
}

#[test]
fn bulk_emit_is_byte_deterministic_on_hybrid_dex_plus_hbc() {
    run_pair(
        || {
            let mut dex_ctx =
                CrossLayerContext::parse(&classes_dex(), None).expect("parse DEX");
            let hbc_ctx =
                CrossLayerContext::parse(&minimal_hbc(), None).expect("parse HBC");
            dex_ctx.hbc = hbc_ctx.hbc;
            dex_ctx
        },
        "hybrid",
    );
}

#[test]
fn bulk_emit_is_byte_deterministic_on_hbc_only() {
    run_pair(
        || CrossLayerContext::parse(&minimal_hbc(), None).expect("parse HBC"),
        "hbc-only",
    );
}

/// Scale gate on a real multi-DEX + multi-HBC-function fixture.
/// Catches non-determinism that single-DEX / 0-function fixtures can't
/// — specifically `layers.dex.files[]` array ordering when more than
/// one DEX is processed, and HBC function file ordering when more
/// than one function is emitted. Required gate before adding rayon
/// parallelization at any of the three seams.
///
/// Ignored-by-default because the underlying APK is multi-megabyte
/// and each test run does TWO full emits. Run with
/// `cargo test -- --ignored` locally and in CI release-mode.
#[test]
#[ignore = "scale gate; run via --ignored on release builds"]
fn bulk_emit_is_byte_deterministic_at_scale() {
    let apk = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("worktree parent")
        .join("droidsaw-bench/probe/crosstaint_rn.apk");
    if !apk.exists() {
        eprintln!("skipping scale test: {} not present", apk.display());
        return;
    }
    run_pair(
        || CrossLayerContext::parse(&apk, None).expect("parse hybrid APK"),
        "scale-hybrid",
    );
}
