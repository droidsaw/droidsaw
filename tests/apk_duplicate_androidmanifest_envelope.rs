//! End-to-end regression: the top binary's `collect_findings` surfaces
//! `APK_ZIP_DUPLICATE_ENTRY` against a ZIP with two `AndroidManifest.xml`
//! entries — the CVE-2013-4787 (Master Key) detection shape.
//!
//! Drives the full pipeline:
//!   `CrossLayerContext::parse → Apk::parse (CD-walk → zip_anomalies)
//!    → collect_apk_findings (ZipAnomalyKind::DuplicateEntry →
//!       Finding APK_ZIP_DUPLICATE_ENTRY)
//!    → collect_findings (audit envelope)`
//!
//! E2E test for duplicate ZIP entry detection. The per-walker
//! `Apk::parse → zip_anomalies` chain is already covered by
//! `droidsaw-apk/src/apk/mod.rs:cd_walk_enumerates_n_duplicates_emits_one_anomaly_per_name`
//! and a sibling; this test verifies the wire-up from anomaly to
//! operator-facing audit envelope.

#![allow(
    clippy::missing_panics_doc,
    reason = "Test harness — hand-rolled wire-format byte encoding from small literal sizes; panics surface as test failures."
)]

use std::io::Write as _;

use droidsaw::commands::collect_findings;
use droidsaw::context::CrossLayerContext;
use droidsaw_common::finding::Severity;

/// Build a minimal STORED-method ZIP carrying duplicate-named entries.
/// Mirrors `droidsaw-apk/src/apk/mod.rs::tests::raw_zip_with_duplicate_entries`;
/// inlined because that helper lives in droidsaw-apk's tests module
/// and is not re-exported.
fn raw_zip_with_duplicate_entries(entries: &[(&str, &[u8])]) -> Vec<u8> {
    const LFH_SIG: u32 = 0x0403_4b50;
    const CDH_SIG: u32 = 0x0201_4b50;
    const EOCD_SIG: u32 = 0x0605_4b50;
    let mut out: Vec<u8> = Vec::new();
    let mut cd: Vec<(String, u32, u32, u32)> = Vec::new();
    for (name, data) in entries {
        let lfh_offset = u32::try_from(out.len()).expect("lfh offset fits u32");
        let name_bytes = name.as_bytes();
        let name_len = u16::try_from(name_bytes.len()).expect("name fits u16");
        let crc = crc32_ieee(data);
        let size = u32::try_from(data.len()).expect("entry data fits u32");
        out.write_all(&LFH_SIG.to_le_bytes()).unwrap();
        out.write_all(&20_u16.to_le_bytes()).unwrap();
        out.write_all(&0_u16.to_le_bytes()).unwrap();
        out.write_all(&0_u16.to_le_bytes()).unwrap();
        out.write_all(&0_u16.to_le_bytes()).unwrap();
        out.write_all(&0x21_u16.to_le_bytes()).unwrap();
        out.write_all(&crc.to_le_bytes()).unwrap();
        out.write_all(&size.to_le_bytes()).unwrap();
        out.write_all(&size.to_le_bytes()).unwrap();
        out.write_all(&name_len.to_le_bytes()).unwrap();
        out.write_all(&0_u16.to_le_bytes()).unwrap();
        out.write_all(name_bytes).unwrap();
        out.write_all(data).unwrap();
        cd.push(((*name).to_string(), crc, size, lfh_offset));
    }
    let cd_offset = u32::try_from(out.len()).expect("cd offset fits u32");
    for (name, crc, size, lfh_offset) in &cd {
        let name_bytes = name.as_bytes();
        let name_len = u16::try_from(name_bytes.len()).unwrap();
        out.write_all(&CDH_SIG.to_le_bytes()).unwrap();
        out.write_all(&20_u16.to_le_bytes()).unwrap();
        out.write_all(&20_u16.to_le_bytes()).unwrap();
        out.write_all(&0_u16.to_le_bytes()).unwrap();
        out.write_all(&0_u16.to_le_bytes()).unwrap();
        out.write_all(&0_u16.to_le_bytes()).unwrap();
        out.write_all(&0x21_u16.to_le_bytes()).unwrap();
        out.write_all(&crc.to_le_bytes()).unwrap();
        out.write_all(&size.to_le_bytes()).unwrap();
        out.write_all(&size.to_le_bytes()).unwrap();
        out.write_all(&name_len.to_le_bytes()).unwrap();
        out.write_all(&0_u16.to_le_bytes()).unwrap();
        out.write_all(&0_u16.to_le_bytes()).unwrap();
        out.write_all(&0_u16.to_le_bytes()).unwrap();
        out.write_all(&0_u16.to_le_bytes()).unwrap();
        out.write_all(&0_u32.to_le_bytes()).unwrap();
        out.write_all(&lfh_offset.to_le_bytes()).unwrap();
        out.write_all(name_bytes).unwrap();
    }
    let cd_size = u32::try_from(out.len()).unwrap() - cd_offset;
    let entry_count = u16::try_from(cd.len()).expect("entry count fits u16");
    out.write_all(&EOCD_SIG.to_le_bytes()).unwrap();
    out.write_all(&0_u16.to_le_bytes()).unwrap();
    out.write_all(&0_u16.to_le_bytes()).unwrap();
    out.write_all(&entry_count.to_le_bytes()).unwrap();
    out.write_all(&entry_count.to_le_bytes()).unwrap();
    out.write_all(&cd_size.to_le_bytes()).unwrap();
    out.write_all(&cd_offset.to_le_bytes()).unwrap();
    out.write_all(&0_u16.to_le_bytes()).unwrap();
    out
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

#[test]
fn collect_findings_surfaces_apk_zip_duplicate_entry_for_duplicate_androidmanifest() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("duplicate-manifest.apk");
    let bytes = raw_zip_with_duplicate_entries(&[
        ("AndroidManifest.xml", b"first-manifest-bytes"),
        ("AndroidManifest.xml", b"second-manifest-bytes"),
    ]);
    std::fs::write(&path, &bytes).expect("write fixture");

    let ctx = CrossLayerContext::parse(&path, None).expect("CrossLayerContext::parse succeeds against duplicate-AndroidManifest ZIP — parse is tolerant; the anomaly is recorded on apk.zip_anomalies");
    let findings = collect_findings(&ctx, 5.0).expect("collect_findings succeeds");
    let dup_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.id == "APK_ZIP_DUPLICATE_ENTRY")
        .collect();
    assert!(
        !dup_findings.is_empty(),
        "audit envelope must surface APK_ZIP_DUPLICATE_ENTRY when the bundle has duplicate AndroidManifest.xml entries (CVE-2013-4787 Master Key shape); got Finding ids: {:?}",
        findings.iter().map(|f| f.id.clone()).collect::<Vec<_>>()
    );
    for f in &dup_findings {
        assert_eq!(
            f.severity,
            Severity::High,
            "APK_ZIP_DUPLICATE_ENTRY must be High severity (Master Key class)"
        );
        assert!(
            f.detail.contains("AndroidManifest.xml"),
            "detail must carry the duplicated entry name for triage; got {:?}",
            f.detail
        );
    }
}
