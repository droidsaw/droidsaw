//! Rayon-vs-single-threaded differential gauge for the audit pipeline.
//!
//! **Acceptance gate:** `collect_findings` invoked on the same
//! `CrossLayerContext` under (a) the default global rayon pool and
//! (b) a scoped single-thread rayon pool MUST produce equal finding
//! sets after canonical sort by `(severity, layer, id, detail, extra)`.
//!
//! If the differential holds, the audit pipeline's use of `par_iter()`
//! is order-independent on the chosen input and dropping rayon would
//! not regress output. If it diverges, rayon has a latent ordering
//! bug that surfaces as a sibling hardening finding before any
//! drop-rayon work proceeds.
//!
//! Productionizes the empirical shell-script gauge that spawns the CLI
//! binary twice with `RAYON_NUM_THREADS=1`; this in-process variant scopes
//! a custom `ThreadPoolBuilder` so the test is CI-cheap.
//!
//! ## Subjects
//!
//! - **Default**: a small synthetic APK built in-process. Modest
//!   finding count, enough to exercise the par_iter() call sites in
//!   `collect_apk_findings` / `collect_findings`.
//! - **Env-var-gated extension**: if
//!   `DROIDSAW_RAYON_DIFF_CORPUS_DIR=<path>` is set, iterate every
//!   `.apk` in that directory and run the differential on each.
//!   Preserves the real-corpus rerun shape from the empirical artifact.

use std::io::Write;

use droidsaw::commands::{collect_findings, DEFAULT_ENTROPY_THRESHOLD_BITS};
use droidsaw::context::CrossLayerContext;
use droidsaw_common::finding::Finding;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

/// Canonical sort for in-memory Vec<Finding>. Mirrors the
/// evidence-envelope DB sort `(severity, layer, id_tag, rowid)` from
/// `closed/evidence-envelope-determinism-invariant.md`; for an
/// in-memory pre-DB comparison, `id` substitutes for `id_tag` and the
/// `detail`/`extra` tail substitutes for `rowid` (the in-memory
/// equivalent of insertion-order disambiguation on identical primary
/// keys). Any consistent total order suffices for the differential —
/// `assert_eq!` on the sorted Vecs is the load-bearing claim.
fn canonical_sort(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| format!("{:?}", a.layer).cmp(&format!("{:?}", b.layer)))
            .then_with(|| a.id.cmp(&b.id))
            .then_with(|| a.detail.cmp(&b.detail))
            .then_with(|| a.extra.cmp(&b.extra))
    });
}

/// Build a minimal synthetic AXML carrying
/// `<manifest package="com.example.differential"
/// usesCleartextTraffic="true">` — the cleartext-traffic attribute is
/// a load-bearing detector trigger that produces a finding on the apk
/// side, exercising the par_iter() inside the apk audit collection.
///
/// Mirrors the AXML byte-builder pattern in
/// `manifest_lenient_recovery.rs` but trimmed to the smallest
/// structure that emits a finding.
#[allow(
    clippy::cast_possible_truncation,
    reason = "PROOF: test harness uses small bounded values (literal sizes, fixture-driven indices); usize↔u32 conversions are lossless on every supported target for these inputs."
)]
fn build_minimal_axml() -> Vec<u8> {
    // 8 strings: 4 attribute names, 1 element name, 1 package value,
    // 1 namespace URI, 1 cleartext flag value.
    let strings: [&str; 8] = [
        "manifest",
        "package",
        "com.example.differential",
        "http://schemas.android.com/apk/res/android",
        "android",
        "usesCleartextTraffic",
        "true",
        "application",
    ];

    let mut body: Vec<u8> = Vec::new();
    let mut offsets: Vec<u32> = Vec::new();
    for s in &strings {
        offsets.push(body.len() as u32);
        let utf16: Vec<u16> = s.encode_utf16().collect();
        body.extend_from_slice(&(utf16.len() as u16).to_le_bytes());
        for c in &utf16 {
            body.extend_from_slice(&c.to_le_bytes());
        }
        body.extend_from_slice(&[0u8, 0u8]);
    }
    while !body.len().is_multiple_of(4) {
        body.push(0);
    }

    let mut out: Vec<u8> = Vec::new();
    // XML header
    out.extend_from_slice(&0x0003_u16.to_le_bytes()); // type RES_XML_TYPE
    out.extend_from_slice(&0x0008_u16.to_le_bytes()); // header_size
    let total_size_offset = out.len();
    out.extend_from_slice(&0_u32.to_le_bytes()); // total_size — patched below

    // String pool chunk
    let pool_chunk_start = out.len();
    out.extend_from_slice(&0x0001_u16.to_le_bytes()); // type RES_STRING_POOL_TYPE
    out.extend_from_slice(&0x001c_u16.to_le_bytes()); // header_size
    let pool_chunk_size_offset = out.len();
    out.extend_from_slice(&0_u32.to_le_bytes()); // chunk size — patched below
    out.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes()); // style_count
    out.extend_from_slice(&0_u32.to_le_bytes()); // flags (UTF-16)
    let strings_start_offset = out.len();
    out.extend_from_slice(&0_u32.to_le_bytes()); // strings start — patched below
    out.extend_from_slice(&0_u32.to_le_bytes()); // styles start
    for o in &offsets {
        out.extend_from_slice(&o.to_le_bytes());
    }
    let strings_data_start = out.len();
    let strings_start_value = (strings_data_start - pool_chunk_start) as u32;
    out[strings_start_offset..strings_start_offset + 4]
        .copy_from_slice(&strings_start_value.to_le_bytes());
    out.extend_from_slice(&body);
    let pool_chunk_size = (out.len() - pool_chunk_start) as u32;
    out[pool_chunk_size_offset..pool_chunk_size_offset + 4]
        .copy_from_slice(&pool_chunk_size.to_le_bytes());

    // Resource ID map chunk (1 attribute → cleartext, ID 0x010103e6)
    out.extend_from_slice(&0x0180_u16.to_le_bytes());
    out.extend_from_slice(&0x0008_u16.to_le_bytes());
    out.extend_from_slice(&0x0000_000c_u32.to_le_bytes());
    out.extend_from_slice(&0x010103e6_u32.to_le_bytes());

    // START_NAMESPACE
    out.extend_from_slice(&0x0100_u16.to_le_bytes());
    out.extend_from_slice(&0x0010_u16.to_le_bytes());
    out.extend_from_slice(&0x0000_0018_u32.to_le_bytes());
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&4_u32.to_le_bytes()); // android
    out.extend_from_slice(&3_u32.to_le_bytes()); // namespace URI

    // START_ELEMENT manifest
    let elem_start = out.len();
    out.extend_from_slice(&0x0102_u16.to_le_bytes());
    out.extend_from_slice(&0x0010_u16.to_le_bytes());
    let elem_size_offset = out.len();
    out.extend_from_slice(&0_u32.to_le_bytes()); // chunk size — patched
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // ns
    out.extend_from_slice(&0_u32.to_le_bytes()); // name="manifest"
    out.extend_from_slice(&0x0014_u16.to_le_bytes()); // attribute_start
    out.extend_from_slice(&0x0014_u16.to_le_bytes()); // attribute_size
    out.extend_from_slice(&2_u16.to_le_bytes()); // attribute_count: package + cleartext
    out.extend_from_slice(&0_u16.to_le_bytes()); // id_index
    out.extend_from_slice(&0_u16.to_le_bytes()); // class_index
    out.extend_from_slice(&0_u16.to_le_bytes()); // style_index

    // attribute 1: package="com.example.differential"
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // ns
    out.extend_from_slice(&1_u32.to_le_bytes()); // name = "package"
    out.extend_from_slice(&2_u32.to_le_bytes()); // raw_value = "com.example.differential"
    out.extend_from_slice(&0x0008_u16.to_le_bytes()); // typed_value size
    out.push(0); // res0
    out.push(0x03); // type STRING
    out.extend_from_slice(&2_u32.to_le_bytes()); // data = string idx 2

    // attribute 2: android:usesCleartextTraffic="true"
    out.extend_from_slice(&3_u32.to_le_bytes()); // ns = "android URI"
    out.extend_from_slice(&5_u32.to_le_bytes()); // name = "usesCleartextTraffic"
    out.extend_from_slice(&6_u32.to_le_bytes()); // raw_value = "true"
    out.extend_from_slice(&0x0008_u16.to_le_bytes());
    out.push(0);
    out.push(0x03);
    out.extend_from_slice(&6_u32.to_le_bytes());

    let elem_size = (out.len() - elem_start) as u32;
    out[elem_size_offset..elem_size_offset + 4].copy_from_slice(&elem_size.to_le_bytes());

    // END_ELEMENT manifest
    out.extend_from_slice(&0x0103_u16.to_le_bytes());
    out.extend_from_slice(&0x0010_u16.to_le_bytes());
    out.extend_from_slice(&0x0000_0018_u32.to_le_bytes());
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());

    // END_NAMESPACE
    out.extend_from_slice(&0x0101_u16.to_le_bytes());
    out.extend_from_slice(&0x0010_u16.to_le_bytes());
    out.extend_from_slice(&0x0000_0018_u32.to_le_bytes());
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&4_u32.to_le_bytes());
    out.extend_from_slice(&3_u32.to_le_bytes());

    let total_size = out.len() as u32;
    out[total_size_offset..total_size_offset + 4].copy_from_slice(&total_size.to_le_bytes());

    out
}

/// Minimal APK with the synthetic AXML at `AndroidManifest.xml`.
/// Single-entry ZIP — smallest fixture that drives a non-empty
/// `CrossLayerContext` through the audit pipeline's apk + dex + hbc
/// par_iter() call sites.
fn write_synthetic_apk(test_tag: &str, axml: &[u8]) -> std::path::PathBuf {
    let pid = std::process::id();
    let path = std::env::temp_dir().join(format!("rayon-diff-{pid}-{test_tag}.apk"));
    let file = std::fs::File::create(&path).expect("create tempfile");
    let mut zw = ZipWriter::new(file);
    let opts: SimpleFileOptions =
        SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    zw.start_file("AndroidManifest.xml", opts).expect("start entry");
    zw.write_all(axml).expect("write axml");
    zw.finish().expect("finalize zip");
    path
}

/// Run `collect_findings` on the same context twice — first via the
/// default global rayon pool, then via a scoped single-thread pool —
/// canonical-sort both, and assert deep equality.
fn assert_rayon_differential(apk_path: &std::path::Path, label: &str) {
    let ctx = CrossLayerContext::parse(apk_path, None)
        .expect("ctx parse must succeed on synthetic apk");

    let mut multi = collect_findings(&ctx, DEFAULT_ENTROPY_THRESHOLD_BITS)
        .expect("multi-threaded collect_findings must succeed");
    let single_pool = rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .expect("single-thread pool build must succeed");
    let mut single = single_pool
        .install(|| collect_findings(&ctx, DEFAULT_ENTROPY_THRESHOLD_BITS))
        .expect("single-threaded collect_findings must succeed");

    assert_eq!(
        multi.len(),
        single.len(),
        "[{label}] finding count diverges: multi={} single={}",
        multi.len(),
        single.len()
    );

    canonical_sort(&mut multi);
    canonical_sort(&mut single);

    // Per-finding equality with index-tagged failure messages so a
    // first-divergence point is immediately visible in the test
    // output. `Finding` derives `PartialEq` so the whole-Vec assert
    // also works; the indexed loop just localises any failure.
    for (i, (m, s)) in multi.iter().zip(single.iter()).enumerate() {
        assert_eq!(
            m, s,
            "[{label}] finding #{i} diverges:\n  multi:  {m:?}\n  single: {s:?}"
        );
    }

    assert_eq!(
        multi, single,
        "[{label}] canonical-sorted finding Vecs must be deeply equal"
    );
}

#[test]
fn rayon_differential_holds_on_synthetic_apk() {
    let axml = build_minimal_axml();
    let path = write_synthetic_apk("synthetic_cleartext", &axml);
    assert_rayon_differential(&path, "synthetic_cleartext");
}

/// Env-var-gated rerun on a real-APK corpus directory. Set
/// `DROIDSAW_RAYON_DIFF_CORPUS_DIR=<path>` and the test iterates every
/// `.apk` in `<path>` running the differential on each.
///
/// Silently passes when the env var is unset so default CI runs without
/// access to a real-APK corpus skip this body.
#[test]
fn rayon_differential_holds_on_corpus_dir_when_set() {
    let Ok(dir) = std::env::var("DROIDSAW_RAYON_DIFF_CORPUS_DIR") else {
        // Unset → silently pass. Documented in the test docstring + brief.
        return;
    };
    let path = std::path::Path::new(&dir);
    if !path.is_dir() {
        panic!(
            "DROIDSAW_RAYON_DIFF_CORPUS_DIR={dir} must point at an existing directory"
        );
    }

    let mut apks: Vec<std::path::PathBuf> = std::fs::read_dir(path)
        .expect("read corpus dir")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "apk"))
        .collect();
    apks.sort();

    assert!(
        !apks.is_empty(),
        "DROIDSAW_RAYON_DIFF_CORPUS_DIR={dir} contains no .apk files"
    );

    for apk in &apks {
        let label = apk
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("<unknown>");
        assert_rayon_differential(apk, label);
    }
}
