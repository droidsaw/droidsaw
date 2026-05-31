//! Integration tests for `droidsaw triage promote`.
//!
//! Each test synthesizes a minimal crash bundle (metadata.json + backtrace.txt)
//! and a fake workspace skeleton (`<crate>/tests/...` directory), invokes the
//! library entry point `commands::triage::promote`, and asserts the plan +
//! disk effects.

use std::fs;
use std::path::{Path, PathBuf};

use droidsaw::commands::triage::{PromoteArgs, promote};
use serde_json::Value;

/// Write a synthetic bundle + backtrace + dummy input file. Returns
/// `(workspace_root, bundle_dir, input_path)`.
fn make_bundle(
    scratch: &Path,
    krate_dir: &str,
    input_hash: &str,
    backtrace: &str,
    panic_message: &str,
    stages: &[&str],
    input_bytes: &[u8],
) -> (PathBuf, PathBuf, PathBuf) {
    let workspace = scratch.to_path_buf();

    // Fake crate skeleton: workspace/<crate>/tests/fixtures is enough for
    // plan_promotion to succeed because we only need crate_root to be a dir.
    fs::create_dir_all(workspace.join(krate_dir).join("tests")).unwrap();

    // Bundle dir: workspace/.droidsaw-crash/<hash>/
    let bundle_dir = workspace.join(".droidsaw-crash").join(input_hash);
    fs::create_dir_all(&bundle_dir).unwrap();
    fs::write(bundle_dir.join("backtrace.txt"), backtrace).unwrap();

    let stages_json: Vec<_> = stages
        .iter()
        .enumerate()
        .map(|(i, name)| {
            serde_json::json!({
                "seq": i,
                "name": name,
                "file": format!("stage-{i:02}-{name}.ron"),
            })
        })
        .collect();

    let metadata = serde_json::json!({
        "version": 1,
        "timestamp": "2026-04-17T00:00:00Z",
        "timestamp_unix_nanos": 1_700_000_000_000_000_000_u64,
        "panic": {
            "file": "src/example.rs",
            "line": 42,
            "col": 7,
            "message": panic_message,
            "thread": "main",
        },
        "input_hash": input_hash,
        "stages": stages_json,
        "droidsaw_common_version": "0.1.0",
    });
    fs::write(
        bundle_dir.join("metadata.json"),
        serde_json::to_string_pretty(&metadata).unwrap(),
    )
    .unwrap();

    let input_path = workspace.join(format!("{input_hash}.bin"));
    fs::write(&input_path, input_bytes).unwrap();

    (workspace, bundle_dir, input_path)
}

/// Sanity check that the emitted skeleton is balanced-brace syntactically
/// plausible Rust. We avoid pulling `syn` for this; the shape we emit is
/// constrained and a brace-count check is sufficient to catch regression.
fn assert_skeleton_syntactic(skeleton: &str) {
    assert!(
        skeleton.contains("#[test]"),
        "skeleton missing #[test]:\n{skeleton}"
    );
    assert!(
        skeleton.contains("include_bytes!("),
        "skeleton missing include_bytes!:\n{skeleton}"
    );
    let open_braces = skeleton.chars().filter(|&c| c == '{').count();
    let close_braces = skeleton.chars().filter(|&c| c == '}').count();
    assert_eq!(
        open_braces, close_braces,
        "unbalanced braces in skeleton:\n{skeleton}"
    );
    let open_paren = skeleton.chars().filter(|&c| c == '(').count();
    let close_paren = skeleton.chars().filter(|&c| c == ')').count();
    assert_eq!(
        open_paren, close_paren,
        "unbalanced parens in skeleton:\n{skeleton}"
    );
}

#[test]
fn dry_run_for_dex_ssa_bundle() {
    let tmp = tempfile::tempdir().unwrap();
    let backtrace = "\
   0: droidsaw_common::diag::init::{{closure}}
   1: std::panicking::panic_with_hook
   2: core::panicking::panic_fmt
   3: droidsaw_dex::ssa::Builder::build_ssa
   4: droidsaw_dex::ssa::SsaBody::build
   5: droidsaw_dex::cfg::Cfg::build
   6: droidsaw_dex::parser::parse_class_defs
   7: smoke_dex::main
";
    let (workspace, bundle_dir, input) = make_bundle(
        tmp.path(),
        "droidsaw-dex",
        "deadbeefcafebabe",
        backtrace,
        "attempt to add with overflow",
        &["parser", "decode", "cfg"],
        b"dummy dex bytes",
    );

    let args = PromoteArgs {
        bundle: bundle_dir.clone(),
        input: Some(input.clone()),
        crate_override: None,
        target: None,
        workspace: Some(workspace.clone()),
        write: false,
    };
    let plan: Value = promote(args).expect("promote dry-run succeeds");

    assert_eq!(plan["crate"], "droidsaw-dex");
    assert_eq!(plan["target"], "fuzz_ssa");
    assert_eq!(plan["input_hash"], "deadbeefcafebabe");
    assert_eq!(plan["wrote"], false);
    assert_eq!(plan["input_bytes"], 15);
    // `plan_promotion` canonicalizes the workspace (`args.workspace.canonicalize()`),
    // so the expected path must too — otherwise the tmpdir symlink (e.g. macOS
    // `/tmp` -> `/private/tmp`) makes this exact-string compare spuriously fail.
    assert_eq!(
        plan["fixture_path"].as_str().unwrap(),
        workspace
            .canonicalize()
            .unwrap()
            .join("droidsaw-dex/tests/fixtures/adversarial/fuzz_ssa/deadbeefcafebabe.bin")
            .display()
            .to_string()
    );
    assert!(plan["written_files"].as_array().unwrap().is_empty());

    let skeleton = plan["test_skeleton"].as_str().expect("test_skeleton present");
    assert_skeleton_syntactic(skeleton);
    assert!(skeleton.contains("drive_ssa"), "skeleton uses drive_ssa helper");
    assert!(skeleton.contains("DexError::InvalidInstruction"), "suggests InvalidInstruction");

    // Dry-run must NOT touch disk.
    assert!(
        !workspace
            .join("droidsaw-dex/tests/fixtures/adversarial/fuzz_ssa/deadbeefcafebabe.bin")
            .exists()
    );
}

#[test]
fn write_mode_for_hermes_cfg_bundle() {
    let tmp = tempfile::tempdir().unwrap();
    let backtrace = "\
   0: droidsaw_common::diag::init::{{closure}}
   1: std::panicking::panic_with_hook
   2: core::panicking::panic_fmt
   3: droidsaw_hermes::decompile::cfg::Cfg::build
   4: droidsaw_hermes::parser::HbcFile::parse
   5: smoke_hermes::main
";
    let (workspace, bundle_dir, input) = make_bundle(
        tmp.path(),
        "droidsaw-hermes",
        "0ee9925d6f02",
        backtrace,
        "unsupported bytecode version 25088",
        &["parser", "cfg"],
        b"dummy hbc bytes",
    );

    let args = PromoteArgs {
        bundle: bundle_dir.clone(),
        input: Some(input.clone()),
        crate_override: None,
        target: None,
        workspace: Some(workspace.clone()),
        write: true,
    };
    let plan: Value = promote(args).expect("promote --write succeeds");

    assert_eq!(plan["crate"], "droidsaw-hermes");
    assert_eq!(plan["target"], "fuzz_cfg");
    assert_eq!(plan["wrote"], true);

    let fixture_path = workspace
        .join("droidsaw-hermes/tests/fixtures/adversarial/fuzz_cfg/0ee9925d6f02.bin");
    let copied = fs::read(&fixture_path).expect("fixture file copied");
    assert_eq!(copied, b"dummy hbc bytes");

    let adversarial = workspace.join("droidsaw-hermes/tests/adversarial.rs");
    let body = fs::read_to_string(&adversarial).expect("adversarial.rs created");
    assert!(body.contains("fuzz_cfg_0ee9925d6f02_triage"), "test fn name in file");
    assert!(body.contains("first_cfg_build_err"), "uses helper name");
    assert!(body.contains("HermesError::UnsupportedVersion"), "suggested variant in banner");

    let skeleton = plan["test_skeleton"].as_str().unwrap();
    assert_skeleton_syntactic(skeleton);
}

#[test]
fn write_mode_appends_to_existing_adversarial_rs() {
    let tmp = tempfile::tempdir().unwrap();
    let backtrace = "\
   0: droidsaw_common::diag::init::{{closure}}
   1: core::panicking::panic_fmt
   2: droidsaw_apk::binary_xml::BinaryXml::decode
   3: droidsaw_apk::apk::Apk::parse
";
    let (workspace, bundle_dir, input) = make_bundle(
        tmp.path(),
        "droidsaw-apk",
        "f00dbeef",
        backtrace,
        "axml string_count overflow: count 1073741824 stride 4 exceeds available 28 bytes",
        &["binary_xml"],
        b"axml bytes",
    );

    // Seed an existing adversarial.rs so the promoter must append.
    let adversarial = workspace.join("droidsaw-apk/tests/adversarial.rs");
    fs::write(
        &adversarial,
        "//! Preexisting apk adversarial tests.\n\n#[test]\nfn sentinel_test() {}\n",
    )
    .unwrap();

    let args = PromoteArgs {
        bundle: bundle_dir.clone(),
        input: Some(input.clone()),
        crate_override: None,
        target: None,
        workspace: Some(workspace.clone()),
        write: true,
    };
    let plan: Value = promote(args).expect("promote succeeds on apk bundle");

    assert_eq!(plan["crate"], "droidsaw-apk");
    assert_eq!(plan["target"], "fuzz_binary_xml");

    let body = fs::read_to_string(&adversarial).unwrap();
    assert!(body.contains("sentinel_test"), "preexisting content preserved");
    assert!(body.contains("fuzz_binary_xml_f00dbeef_triage"), "new stub appended");

    let fixture = workspace
        .join("droidsaw-apk/tests/fixtures/adversarial/fuzz_binary_xml/f00dbeef.bin");
    assert_eq!(fs::read(&fixture).unwrap(), b"axml bytes");
}

#[test]
fn crate_override_wins_when_inference_ambiguous() {
    let tmp = tempfile::tempdir().unwrap();
    // Backtrace with frames from both dex and hermes — classifier would
    // otherwise report Ambiguous.
    let backtrace = "\
   0: droidsaw_common::diag::init::{{closure}}
   1: droidsaw_dex::ssa::Builder::build_ssa
   2: droidsaw_hermes::parser::HbcFile::parse
";
    let (workspace, bundle_dir, input) = make_bundle(
        tmp.path(),
        "droidsaw-dex",
        "abcd1234",
        backtrace,
        "forced",
        &[],
        b"bytes",
    );

    let err = promote(PromoteArgs {
        bundle: bundle_dir.clone(),
        input: Some(input.clone()),
        crate_override: None,
        target: None,
        workspace: Some(workspace.clone()),
        write: false,
    })
    .expect_err("inference must reject ambiguous bundles");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("multiple workspace crates") || msg.contains("Ambiguous"),
        "expected ambiguity surface, got: {msg}"
    );

    // With --crate dex, we still need --target because the backtrace contains
    // both build_ssa (dex) and HbcFile::parse (hermes), but target inference
    // only considers frames matching the selected crate.
    let plan: Value = promote(PromoteArgs {
        bundle: bundle_dir.clone(),
        input: Some(input.clone()),
        crate_override: Some("droidsaw-dex".to_string()),
        target: None,
        workspace: Some(workspace.clone()),
        write: false,
    })
    .expect("--crate dex resolves ambiguity");
    assert_eq!(plan["crate"], "droidsaw-dex");
    assert_eq!(plan["target"], "fuzz_ssa");
}

#[test]
fn missing_metadata_surfaces_clean_error() {
    let tmp = tempfile::tempdir().unwrap();
    let bundle_dir = tmp.path().join("empty-bundle");
    fs::create_dir_all(&bundle_dir).unwrap();

    let err = promote(PromoteArgs {
        bundle: bundle_dir.clone(),
        input: None,
        crate_override: None,
        target: None,
        workspace: Some(tmp.path().to_path_buf()),
        write: false,
    })
    .expect_err("missing metadata.json must Err, not panic");
    let msg = format!("{err:#}");
    assert!(msg.contains("metadata.json"), "error names metadata.json: {msg}");
}

#[test]
fn missing_input_without_sibling_surfaces_clean_error() {
    let tmp = tempfile::tempdir().unwrap();
    let backtrace = "\
   0: droidsaw_common::diag::init::{{closure}}
   1: droidsaw_dex::DexFile::parse
";
    let (_workspace, bundle_dir, _input) = make_bundle(
        tmp.path(),
        "droidsaw-dex",
        "deadc0de",
        backtrace,
        "slice index",
        &["parser"],
        b"x",
    );

    // Don't pass --input and don't drop an input.bin sibling.
    let err = promote(PromoteArgs {
        bundle: bundle_dir.clone(),
        input: None,
        crate_override: None,
        target: None,
        workspace: Some(tmp.path().to_path_buf()),
        write: false,
    })
    .expect_err("no input must Err");
    let msg = format!("{err:#}");
    assert!(msg.contains("--input"), "error names --input flag: {msg}");
}
