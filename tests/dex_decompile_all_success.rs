//! Success-path coverage for `dex_decompile_all`.
//!
//! Covers the two output modes shipped by the decompile-all stream:
//!   1. Streaming — writes `// ==class <descriptor>==` markers + source
//!      blocks into the writer; no summary line.
//!   2. `--out <dir>` — writes one `<dir>/<package>/<class>.java` per
//!      class and emits a single-line JSON summary to the writer.
//!
//! No byte-for-byte goldens: the dex crate's emit layer is covered by
//! its own fixtures. These tests assert structural invariants that the
//! top-binary's dispatch + file-tree layout guarantees.

use std::path::PathBuf;

use droidsaw::context::CrossLayerContext;

fn classes_dex_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("worktree has parent")
        .join("droidsaw-dex/tests/fixtures/classes.dex")
}

#[test]
fn streaming_mode_emits_class_markers() {
    let path = classes_dex_path();
    let ctx = CrossLayerContext::parse(&path, None).expect("classes.dex parses");
    let class_count = ctx.dex[0].class_defs.len();
    assert!(class_count >= 1, "classes.dex must have at least one class");

    let mut buf: Vec<u8> = Vec::new();
    droidsaw::commands::dex_decompile_all(&ctx, &mut buf, None)
        .expect("streaming mode must succeed on well-formed DEX");

    let text = String::from_utf8(buf).expect("decompile output is UTF-8");
    let marker_count = text.matches("// ==class ").count();
    assert_eq!(
        marker_count, class_count,
        "one '// ==class ' marker per class_def; got {marker_count} for {class_count} classes"
    );
    assert!(
        !text.contains("// ==class ==") && !text.contains("// ==class ;=="),
        "no empty descriptors leak into streaming output: {text:?}"
    );
}

#[test]
fn out_dir_mode_writes_one_java_file_per_class() {
    let path = classes_dex_path();
    let ctx = CrossLayerContext::parse(&path, None).expect("classes.dex parses");
    let class_count = ctx.dex[0].class_defs.len();

    let tmp = tempfile::tempdir().expect("tempdir");
    let mut buf: Vec<u8> = Vec::new();
    droidsaw::commands::dex_decompile_all(&ctx, &mut buf, Some(tmp.path()))
        .expect("out_dir mode must succeed on well-formed DEX");

    let mut java_files = Vec::new();
    for entry in walkdir::WalkDir::new(tmp.path()) {
        let entry = entry.expect("walkdir");
        if entry.file_type().is_file()
            && entry.path().extension().and_then(|e| e.to_str()) == Some("java")
        {
            java_files.push(entry.into_path());
        }
    }
    assert_eq!(
        java_files.len(),
        class_count,
        "one .java per class_def; got {} files for {class_count} classes",
        java_files.len()
    );

    let summary = String::from_utf8(buf).expect("summary is UTF-8");
    assert!(
        summary.contains(&format!("\"decompiled\":{class_count}")),
        "summary must report decompiled count; got {summary:?}"
    );
    assert!(
        summary.contains("\"out_dir\":"),
        "summary must include out_dir key; got {summary:?}"
    );

    for f in &java_files {
        let rel = f.strip_prefix(tmp.path()).expect("file under tmp root");
        let as_str = rel.to_string_lossy();
        assert!(
            !as_str.starts_with(".java") && !as_str.starts_with('/'),
            "no class emits at tmp root (old unwrap_or_default regression); got {as_str:?}"
        );
    }
}
