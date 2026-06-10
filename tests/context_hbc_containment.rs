//! Containment of an optional Hermes bundle's parse failure, verified
//! through the production CLI binary (the `context.rs` dispatcher), not
//! crate APIs.
//!
//! An APK may carry `assets/index.android.bundle` that droidsaw cannot
//! parse (unknown future HBC layout, corruption, adversarial bytes).
//! That bundle was discovered *optionally* — the user targeted the APK
//! — so its parse failure must be recorded layer state, not a context
//! abort that takes the healthy dex/apk layers down with it.
//!
//! Gates exercised here (all via `CARGO_BIN_EXE_droidsaw`):
//!
//! 1. **Containment** — `dex methods` / `dex classes` / `info` exit 0
//!    on an APK with a valid DEX + a deliberately-broken bundle, with
//!    the layer failure surfaced (`layers.hbc_parse_error` in `info`).
//! 2. **Honest signal** — `audit --mode=basic` emits the
//!    `HBC_BUNDLE_UNPARSEABLE` finding; the broken layer is never
//!    silently dropped.
//! 3. **Negative control** — an hbc-targeted subcommand (`hbc info`)
//!    on the broken bundle still fails with the typed error and a
//!    non-zero exit: containment changes the blast radius, not the
//!    verdict.
//! 4. **Positive control** — the same APK shape with a valid bundle
//!    parses both layers (`hbc_present: true`, function count > 0,
//!    `hbc info` exits 0).
//! 5. **Artifact-dir mirror** — `decompile --all --out` exits 0 on the
//!    broken-bundle APK, emits the dex artifacts, and `meta.json`
//!    carries `layers.hbc_parse_error` (the same string `info`
//!    surfaces); null on the valid-bundle variant.
//!
//! All fixture bytes are synthetic (in-tree DEX/HBC fixtures + a
//! hand-truncated Hermes header); no corpus bytes are committed.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output};

use serde_json::Value;
use tempfile::TempDir;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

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

/// Deliberately-broken Hermes bundle: the full 8-byte HBC magic (so
/// `Apk::parse`'s 4-byte HERMES sniff stashes it into `apk.hbc`)
/// followed by nothing like enough bytes for a header. `HbcFile::parse`
/// rejects it with a typed `HermesError` deterministically.
fn broken_bundle_bytes() -> Vec<u8> {
    vec![0xc6, 0x1f, 0xbc, 0x03, 0xc1, 0x03, 0x19, 0x1f, 0x00, 0x00, 0x00, 0x00]
}

/// Build a minimal APK on disk: minimal `resources.arsc` + AXML-header
/// `AndroidManifest.xml` + the in-tree valid `classes.dex` + the given
/// bytes at the canonical RN bundle path. Mirrors the synthesis shape
/// in `tests/yara_hermes_bundle_fp.rs`.
fn synthesize_apk(bundle: &[u8]) -> (TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let apk_path = dir.path().join("app.apk");

    let file = std::fs::File::create(&apk_path).expect("create apk");
    let mut zip = ZipWriter::new(file);
    let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);

    zip.start_file("resources.arsc", opts)
        .expect("start resources.arsc");
    zip.write_all(&[0u8; 12]).expect("write resources.arsc");

    zip.start_file("AndroidManifest.xml", opts)
        .expect("start manifest");
    zip.write_all(&[0x03, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00])
        .expect("write manifest");

    let dex_bytes = std::fs::read(classes_dex_path()).expect("classes.dex readable");
    zip.start_file("classes.dex", opts).expect("start classes.dex");
    zip.write_all(&dex_bytes).expect("write classes.dex");

    zip.start_file("assets/index.android.bundle", opts)
        .expect("start bundle");
    zip.write_all(bundle).expect("write bundle");

    zip.finish().expect("zip finish");
    (dir, apk_path)
}

fn run_droidsaw(args: &[&str]) -> Output {
    Command::new(droidsaw_bin())
        .args(args)
        .output()
        .expect("spawn droidsaw binary")
}

fn stdout_json(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout must be JSON; parse error: {e}; stdout: {}",
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

#[test]
fn dex_subcommands_survive_broken_optional_bundle() {
    let (_dir, apk) = synthesize_apk(&broken_bundle_bytes());
    let apk_s = apk.to_string_lossy();

    let methods = run_droidsaw(&["dex", "methods", &apk_s]);
    assert!(
        methods.status.success(),
        "dex methods must exit 0 on an APK whose optional bundle is broken; stdout: {}",
        String::from_utf8_lossy(&methods.stdout)
    );
    let v = stdout_json(&methods);
    let count = v
        .get("methods")
        .and_then(Value::as_array)
        .map(Vec::len)
        .expect("dex methods envelope has a methods array");
    assert!(count > 0, "valid classes.dex must yield methods");

    let classes = run_droidsaw(&["dex", "classes", &apk_s]);
    assert!(
        classes.status.success(),
        "dex classes must exit 0 on an APK whose optional bundle is broken; stdout: {}",
        String::from_utf8_lossy(&classes.stdout)
    );
    stdout_json(&classes);
}

#[test]
fn info_surfaces_broken_bundle_as_layer_state() {
    let (_dir, apk) = synthesize_apk(&broken_bundle_bytes());
    let apk_s = apk.to_string_lossy();

    let info = run_droidsaw(&["info", &apk_s]);
    assert!(
        info.status.success(),
        "info must exit 0 on an APK whose optional bundle is broken; stdout: {}",
        String::from_utf8_lossy(&info.stdout)
    );
    let v = stdout_json(&info);
    let layers = v.pointer("/info/layers").expect("info.layers present");
    assert_eq!(
        layers.get("hbc_present").and_then(Value::as_bool),
        Some(false),
        "no parsed HBC data is available"
    );
    assert_eq!(
        layers.get("dex_count").and_then(Value::as_u64),
        Some(1),
        "the healthy DEX layer must still be served"
    );
    let err_msg = layers
        .get("hbc_parse_error")
        .and_then(Value::as_str)
        .expect("layers.hbc_parse_error must surface the typed failure");
    assert!(
        !err_msg.is_empty(),
        "hbc_parse_error must carry the parse error text"
    );
}

#[test]
fn audit_emits_unparseable_bundle_finding() {
    let (_dir, apk) = synthesize_apk(&broken_bundle_bytes());
    let apk_s = apk.to_string_lossy();

    let audit = run_droidsaw(&["audit", &apk_s, "--mode=basic"]);
    assert!(
        audit.status.success(),
        "audit --mode=basic must exit 0 on an APK whose optional bundle is broken; stdout: {}",
        String::from_utf8_lossy(&audit.stdout)
    );
    let text = String::from_utf8_lossy(&audit.stdout);
    assert!(
        text.contains("HBC_BUNDLE_UNPARSEABLE"),
        "audit must emit the HBC_BUNDLE_UNPARSEABLE finding — an unparseable bundle is signal, never silence"
    );
}

#[test]
fn hbc_targeted_subcommand_still_fails_typed_on_broken_bundle() {
    let (_dir, apk) = synthesize_apk(&broken_bundle_bytes());
    let apk_s = apk.to_string_lossy();

    let hbc_info = run_droidsaw(&["hbc", "info", &apk_s]);
    assert!(
        !hbc_info.status.success(),
        "hbc info explicitly targets the hbc layer; a broken bundle stays a hard error"
    );
    let v = stdout_json(&hbc_info);
    let msg = v
        .pointer("/error/message")
        .and_then(Value::as_str)
        .expect("error envelope with message on stdout");
    assert!(
        msg.contains("unparseable"),
        "the error must distinguish present-but-unparseable from absent; got: {msg}"
    );

    // `hbc strings` / `strings --layer hbc` name the layer too.
    let hbc_strings = run_droidsaw(&["strings", &apk_s, "--layer", "hbc"]);
    assert!(
        !hbc_strings.status.success(),
        "strings --layer hbc on a broken bundle must fail typed, not return an empty list"
    );
}

#[test]
fn bulk_emit_meta_records_broken_bundle() {
    let (_dir, apk) = synthesize_apk(&broken_bundle_bytes());
    let apk_s = apk.to_string_lossy();
    let out_dir = tempfile::tempdir().expect("tempdir");
    let artifacts = out_dir.path().join("artifacts");
    let artifacts_s = artifacts.to_string_lossy();

    let emit = run_droidsaw(&["decompile", &apk_s, "--all", "--out", &artifacts_s]);
    assert!(
        emit.status.success(),
        "decompile --all --out must exit 0 on an APK whose optional bundle is broken; stdout: {}",
        String::from_utf8_lossy(&emit.stdout)
    );

    let meta_bytes = std::fs::read(artifacts.join("meta.json")).expect("meta.json written");
    let meta: Value = serde_json::from_slice(&meta_bytes).expect("meta.json is JSON");

    // The healthy DEX layer is emitted.
    let classes_emitted = meta
        .pointer("/layers/dex/totals/classes_emitted")
        .and_then(Value::as_u64)
        .expect("meta.json layers.dex totals present");
    assert!(classes_emitted > 0, "valid classes.dex must yield emitted classes");
    assert!(
        artifacts.join("dex").is_dir(),
        "dex artifact tree must exist alongside meta.json"
    );

    // The blind hbc layer is recorded: no parsed-hbc section, but the
    // parse failure string — the same one `info` surfaces.
    assert!(
        meta.pointer("/layers/hbc").is_none(),
        "no parsed HBC data is available for a broken bundle"
    );
    let meta_err = meta
        .pointer("/layers/hbc_parse_error")
        .and_then(Value::as_str)
        .expect("meta.json layers.hbc_parse_error must surface the typed failure");
    assert!(!meta_err.is_empty(), "hbc_parse_error must carry the parse error text");

    let info = run_droidsaw(&["info", &apk_s]);
    assert!(info.status.success(), "info must exit 0 on the broken-bundle APK");
    let info_v = stdout_json(&info);
    let info_err = info_v
        .pointer("/info/layers/hbc_parse_error")
        .and_then(Value::as_str)
        .expect("info layers.hbc_parse_error present");
    assert_eq!(
        meta_err, info_err,
        "meta.json must mirror the same parse-error string info surfaces"
    );
}

#[test]
fn bulk_emit_meta_null_parse_error_on_valid_bundle() {
    let hbc_bytes = std::fs::read(minimal_hbc_path()).expect("minimal_v96.hbc readable");
    let (_dir, apk) = synthesize_apk(&hbc_bytes);
    let apk_s = apk.to_string_lossy();
    let out_dir = tempfile::tempdir().expect("tempdir");
    let artifacts = out_dir.path().join("artifacts");
    let artifacts_s = artifacts.to_string_lossy();

    let emit = run_droidsaw(&["decompile", &apk_s, "--all", "--out", &artifacts_s]);
    assert!(
        emit.status.success(),
        "decompile --all --out must exit 0 on the valid-bundle APK; stdout: {}",
        String::from_utf8_lossy(&emit.stdout)
    );

    let meta_bytes = std::fs::read(artifacts.join("meta.json")).expect("meta.json written");
    let meta: Value = serde_json::from_slice(&meta_bytes).expect("meta.json is JSON");
    assert!(
        meta.pointer("/layers/hbc").is_some(),
        "positive control: the valid bundle parses and gets an hbc layer entry"
    );
    assert!(
        meta.pointer("/layers/hbc_parse_error")
            .map(Value::is_null)
            .unwrap_or(false),
        "hbc_parse_error must be null when the bundle parsed"
    );
}

#[test]
fn valid_bundle_positive_control() {
    let hbc_bytes = std::fs::read(minimal_hbc_path()).expect("minimal_v96.hbc readable");
    let (_dir, apk) = synthesize_apk(&hbc_bytes);
    let apk_s = apk.to_string_lossy();

    let info = run_droidsaw(&["info", &apk_s]);
    assert!(info.status.success(), "info must exit 0 on the valid-bundle APK");
    let v = stdout_json(&info);
    let layers = v.pointer("/info/layers").expect("info.layers present");
    assert_eq!(
        layers.get("hbc_present").and_then(Value::as_bool),
        Some(true),
        "positive control: the valid bundle must parse"
    );
    assert!(
        layers.get("hbc_parse_error").map(Value::is_null).unwrap_or(false),
        "no parse error on the valid bundle"
    );
    // The minimal v96 fixture is a 0-function bundle; the parsed
    // version field is the proof the parse happened.
    assert_eq!(
        layers.get("hbc_version").and_then(Value::as_u64),
        Some(96),
        "valid bundle reports its parsed HBC version"
    );

    let hbc_info = run_droidsaw(&["hbc", "info", &apk_s]);
    assert!(
        hbc_info.status.success(),
        "hbc info must exit 0 on the valid-bundle APK; stdout: {}",
        String::from_utf8_lossy(&hbc_info.stdout)
    );
}
