//! Regression test for the AXML-findings silent-drop in the audit envelope.
//!
//! droidsaw computes AXML parse-time findings (e.g.
//! `AXML_NON_CANONICAL_HEADER_SIZE`, `AXML_MULTIPLE_ROOTS`) during
//! binary-XML decode. The audit envelope assembler `collect_apk_findings`
//! re-parses the manifest via `Manifest::from_binary_xml_with_config`.
//! Before the wire, that function exposed only the manifest and the
//! unknown-chunk catalogue, so every AXML finding was dropped at the
//! crate boundary and zero `AXML_*` ids ever reached `audit` output.
//!
//! This test drives the audit path end-to-end and asserts that
//! `AXML_NON_CANONICAL_HEADER_SIZE` appears in the findings envelope. It
//! fails before the `findings.extend(axml_findings)` wire (proving the
//! silent-drop) and passes after.
//!
//! The fixture is the same byte stream the apk-side regression covers
//! (`droidsaw-apk/tests/fixtures/adversarial/binary_xml/non_canonical_header_size.bin`),
//! embedded here so the top-binary test stays self-contained: a
//! `START_ELEMENT` with `header_size = 32` instead of the canonical 16.
//! It parses to a valid `<manifest>` root, so the manifest path returns
//! `Ok` and the non-canonical finding rides the third tuple element.

use std::io::Write;

use droidsaw::commands::collect_findings;
use droidsaw::context::CrossLayerContext;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

/// `non_canonical_header_size.bin` — START_ELEMENT with header_size=32
/// (canonical 16), attribute records placed relative to the declared
/// anchor. Parses to a valid `<manifest>` root; the decode records one
/// `AXML_NON_CANONICAL_HEADER_SIZE` finding.
const NON_CANONICAL_HEADER_AXML: [u8; 172] = [
    0x03, 0x00, 0x08, 0x00, 0xac, 0x00, 0x00, 0x00, 0x01, 0x00, 0x1c, 0x00,
    0x44, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x01, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x0e, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x08, 0x08, 0x6d, 0x61, 0x6e, 0x69, 0x66, 0x65, 0x73,
    0x74, 0x00, 0x09, 0x09, 0x74, 0x65, 0x73, 0x74, 0x5f, 0x61, 0x74, 0x74,
    0x72, 0x00, 0x00, 0x00, 0x02, 0x01, 0x20, 0x00, 0x48, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xff, 0xff, 0xff, 0xff, 0x01, 0x00, 0x00, 0x00, 0x14, 0x00, 0x14, 0x00,
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
    0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x03,
    0x00, 0x00, 0x00, 0x00, 0x03, 0x01, 0x10, 0x00, 0x18, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x00, 0x00, 0x00, 0x00,
];

/// Minimal APK with the synthetic AXML at `AndroidManifest.xml`. No
/// dex / no native libs — the audit path consumes the manifest stream
/// for the AXML-findings wire, so a single-entry zip is the smallest
/// fixture that exercises the path end-to-end.
fn write_apk_with_axml(test_tag: &str, axml: &[u8]) -> std::path::PathBuf {
    let pid = std::process::id();
    let path = std::env::temp_dir().join(format!("axml-audit-wire-{pid}-{test_tag}.apk"));
    let file = std::fs::File::create(&path).expect("create tempfile");
    let mut zw = ZipWriter::new(file);
    let opts: SimpleFileOptions =
        SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    zw.start_file("AndroidManifest.xml", opts)
        .expect("start entry");
    zw.write_all(axml).expect("write axml");
    zw.finish().expect("finalize zip");
    path
}

#[test]
fn audit_surfaces_axml_non_canonical_header_size_finding() {
    // Negative control: the manifest parses to a valid root, so the
    // only AXML signal in play is the non-canonical-header finding. If
    // the wire is missing, this id never reaches `collect_findings`.
    let path = write_apk_with_axml("non_canonical", &NON_CANONICAL_HEADER_AXML);

    let ctx = CrossLayerContext::parse(&path, None).expect("ctx parse");
    let findings = collect_findings(&ctx, 4.5).expect("collect_findings must succeed");

    let nc: Vec<_> = findings
        .iter()
        .filter(|f| f.id == "AXML_NON_CANONICAL_HEADER_SIZE")
        .collect();
    assert_eq!(
        nc.len(),
        1,
        "exactly one AXML_NON_CANONICAL_HEADER_SIZE must reach the audit envelope; got {} \
         (all findings: {:?})",
        nc.len(),
        findings.iter().map(|f| &f.id).collect::<Vec<_>>()
    );

    let f = nc[0];
    assert_eq!(f.severity, droidsaw_common::Severity::Medium);
    assert_eq!(f.layer, droidsaw_common::Layer::Apk);
    assert!(
        f.detail.contains("header_size=32"),
        "detail records the declared value: {}",
        f.detail
    );
    assert!(
        f.detail.contains("expected 16"),
        "detail records the canonical value: {}",
        f.detail
    );

    let _ = std::fs::remove_file(&path);
}
