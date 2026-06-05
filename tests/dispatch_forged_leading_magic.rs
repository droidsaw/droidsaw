//! Regression: the input dispatcher (`CrossLayerContext::parse`) routes a
//! file with forged leading magic but a valid ZIP central directory to the
//! APK parser, so `APK_ZIP_LEADING_NON_ZIP_BYTES` is reachable through
//! `audit` (polymock / Janus content-type evasion — Android's libziparchive
//! is EOCD-anchored and installs such a file regardless of byte 0).
//!
//! Three cases pin the dispatcher contract:
//!   A. valid ZIP with byte-0 magic forged → parse succeeds + the anomaly
//!      surfaces (the fix's positive control).
//!   B. forged magic with NO valid ZIP behind it → still bails (we route
//!      only files that actually parse as a ZIP, never arbitrary garbage).
//!   C. unmodified PK-leading ZIP → parse succeeds + the anomaly does NOT
//!      fire (no regression / false positive on clean input).

#![allow(
    clippy::missing_panics_doc,
    reason = "Test harness — hand-rolled wire-format byte encoding from small literal sizes; panics surface as test failures."
)]

use std::io::Write as _;

use droidsaw::commands::collect_findings;
use droidsaw::context::CrossLayerContext;

/// Build a minimal STORED-method ZIP carrying a single benign entry.
/// No `classes.dex`, so `CrossLayerContext::parse` runs no DEX pass and
/// completes on the bare container.
fn raw_zip_single_entry(name: &str, data: &[u8]) -> Vec<u8> {
    const LFH_SIG: u32 = 0x0403_4b50;
    const CDH_SIG: u32 = 0x0201_4b50;
    const EOCD_SIG: u32 = 0x0605_4b50;
    let mut out: Vec<u8> = Vec::new();
    let name_bytes = name.as_bytes();
    let name_len = u16::try_from(name_bytes.len()).expect("name fits u16");
    let crc = crc32_ieee(data);
    let size = u32::try_from(data.len()).expect("entry data fits u32");

    // Local file header @ offset 0.
    out.write_all(&LFH_SIG.to_le_bytes()).unwrap();
    out.write_all(&20_u16.to_le_bytes()).unwrap(); // version needed
    out.write_all(&0_u16.to_le_bytes()).unwrap(); // gp flags
    out.write_all(&0_u16.to_le_bytes()).unwrap(); // method = STORED
    out.write_all(&0_u16.to_le_bytes()).unwrap(); // modtime
    out.write_all(&0x21_u16.to_le_bytes()).unwrap(); // moddate
    out.write_all(&crc.to_le_bytes()).unwrap();
    out.write_all(&size.to_le_bytes()).unwrap(); // compressed
    out.write_all(&size.to_le_bytes()).unwrap(); // uncompressed
    out.write_all(&name_len.to_le_bytes()).unwrap();
    out.write_all(&0_u16.to_le_bytes()).unwrap(); // extra len
    out.write_all(name_bytes).unwrap();
    out.write_all(data).unwrap();

    // Central directory @ cd_offset.
    let cd_offset = u32::try_from(out.len()).expect("cd offset fits u32");
    out.write_all(&CDH_SIG.to_le_bytes()).unwrap();
    out.write_all(&20_u16.to_le_bytes()).unwrap(); // version made by
    out.write_all(&20_u16.to_le_bytes()).unwrap(); // version needed
    out.write_all(&0_u16.to_le_bytes()).unwrap(); // gp flags
    out.write_all(&0_u16.to_le_bytes()).unwrap(); // method
    out.write_all(&0_u16.to_le_bytes()).unwrap(); // modtime
    out.write_all(&0x21_u16.to_le_bytes()).unwrap(); // moddate
    out.write_all(&crc.to_le_bytes()).unwrap();
    out.write_all(&size.to_le_bytes()).unwrap();
    out.write_all(&size.to_le_bytes()).unwrap();
    out.write_all(&name_len.to_le_bytes()).unwrap();
    out.write_all(&0_u16.to_le_bytes()).unwrap(); // extra len
    out.write_all(&0_u16.to_le_bytes()).unwrap(); // comment len
    out.write_all(&0_u16.to_le_bytes()).unwrap(); // disk number start
    out.write_all(&0_u16.to_le_bytes()).unwrap(); // internal attrs
    out.write_all(&0_u32.to_le_bytes()).unwrap(); // external attrs
    out.write_all(&0_u32.to_le_bytes()).unwrap(); // local header offset
    out.write_all(name_bytes).unwrap();

    let cd_size = u32::try_from(out.len()).unwrap() - cd_offset;
    out.write_all(&EOCD_SIG.to_le_bytes()).unwrap();
    out.write_all(&0_u16.to_le_bytes()).unwrap(); // disk number
    out.write_all(&0_u16.to_le_bytes()).unwrap(); // cd start disk
    out.write_all(&1_u16.to_le_bytes()).unwrap(); // entries this disk
    out.write_all(&1_u16.to_le_bytes()).unwrap(); // entries total
    out.write_all(&cd_size.to_le_bytes()).unwrap();
    out.write_all(&cd_offset.to_le_bytes()).unwrap();
    out.write_all(&0_u16.to_le_bytes()).unwrap(); // comment len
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

const FORGED_ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];

/// A: forged leading magic over a byte-valid ZIP → routed to the parser,
/// `APK_ZIP_LEADING_NON_ZIP_BYTES` surfaces in the audit envelope.
#[test]
fn forged_leading_magic_over_valid_zip_routes_and_flags_leading_non_zip() {
    let mut bytes = raw_zip_single_entry("payload.bin", b"benign-content");
    // Forge byte 0 (the first LFH signature) — central directory unchanged,
    // so the file is still a byte-valid ZIP that libziparchive installs.
    bytes[0..4].copy_from_slice(&FORGED_ELF_MAGIC);

    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("polymock.apk");
    std::fs::write(&path, &bytes).expect("write fixture");

    let ctx = CrossLayerContext::parse(&path, None).expect(
        "dispatcher must route a forged-magic-but-valid-ZIP to Apk::parse, not bail as unrecognized",
    );
    let findings = collect_findings(&ctx, 5.0).expect("collect_findings succeeds");
    assert!(
        findings.iter().any(|f| f.id == "APK_ZIP_LEADING_NON_ZIP_BYTES"),
        "audit envelope must surface APK_ZIP_LEADING_NON_ZIP_BYTES for a forged-magic ZIP; got ids: {:?}",
        findings.iter().map(|f| f.id.clone()).collect::<Vec<_>>()
    );
}

/// B: forged magic with no valid ZIP behind it → the dispatcher still bails
/// (we route only files that actually parse as a ZIP, never raw garbage).
#[test]
fn forged_magic_without_valid_zip_is_still_rejected() {
    let mut bytes = FORGED_ELF_MAGIC.to_vec();
    bytes.extend_from_slice(&[0u8; 256]); // no EOCD, no central directory

    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("garbage.bin");
    std::fs::write(&path, &bytes).expect("write fixture");

    let result = CrossLayerContext::parse(&path, None);
    assert!(
        result.is_err(),
        "forged leading magic with no valid ZIP central directory must be rejected, not routed to the parser",
    );
}

/// C: unmodified PK-leading ZIP → parses, and `LEADING_NON_ZIP_BYTES` does
/// NOT fire (the new fallback path never triggers for clean PK input).
#[test]
fn clean_pk_leading_zip_does_not_flag_leading_non_zip() {
    let bytes = raw_zip_single_entry("payload.bin", b"benign-content");
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("clean.apk");
    std::fs::write(&path, &bytes).expect("write fixture");

    let ctx = CrossLayerContext::parse(&path, None).expect("clean PK-leading ZIP parses");
    let findings = collect_findings(&ctx, 5.0).expect("collect_findings succeeds");
    assert!(
        !findings.iter().any(|f| f.id == "APK_ZIP_LEADING_NON_ZIP_BYTES"),
        "clean PK-leading ZIP must not raise APK_ZIP_LEADING_NON_ZIP_BYTES; got ids: {:?}",
        findings.iter().map(|f| f.id.clone()).collect::<Vec<_>>()
    );
}
