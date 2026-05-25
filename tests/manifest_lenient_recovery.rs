//! Regression tests for `mcp-manifest-lenient-fallback`.
//!
//! Without the guard, `mcp__droidsaw__manifest` returned `MCP error -32603 \
//! structural violation — unknown AXML chunk type: 0x0104` on apps
//! whose manifest carried the commercial-obfuscator marker chunk
//! `0x0104` (DexGuard / Bouncer / Bangcle class) at a non-trivial
//! offset. The `audit` and `signing` tools succeeded on the same APKs;
//! only `manifest` hard-failed.
//!
//! With the guard:
//! 1. `commands::manifest` defaults to **lenient** parsing — unknown
//!    AXML chunk types are skipped and surfaced under
//!    `_meta.warnings` (one entry per skipped chunk: `chunk_type`,
//!    `offset`, optional `note` for known markers).
//! 2. `commands::manifest_with_config` exposes the historical strict
//!    behaviour for callers that explicitly want a hard fail. The MCP
//!    `manifest` tool wires this through the `strict: bool` parameter
//!    (default `false`).
//! 3. The audit pipeline (`collect_apk_findings`) consumes the same
//!    skipped-chunk signal and emits a `COMMERCIAL_OBFUSCATOR_DETECTED`
//!    Info finding (Layer::Apk) when chunk `0x0104` is present, with
//!    the byte offset in the detail string.
//!
//! Apk-side surface — `Manifest::from_binary_xml_with_config`,
//! `BinaryXml::unknown_chunks`, `ParseConfig::lenient` — landed at
//! `droidsaw-apk@57b2b0b`. This test uses the same synthetic AXML
//! byte-builder as `droidsaw-apk/tests/adversarial.rs`
//! `build_axml_manifest_with_0x0104`, inlined here so the top-binary
//! test stays self-contained.

#![allow(
    clippy::cast_possible_truncation,
    reason = "PROOF: test harness uses small bounded values (literal sizes, fixture-driven indices); usize↔u32/u64 conversions are lossless on every supported target for these inputs."
)]

use std::io::Write;

use droidsaw::commands::manifest_with_config;
use droidsaw::context::CrossLayerContext;
use droidsaw_apk::ParseConfig;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

/// Synthetic AXML carrying `<manifest package="com.example.lenient">`
/// with one mid-stream chunk of type `0x0104`. Strict mode bails on
/// the chunk; lenient mode skips and recovers the manifest, recording
/// `(chunk_type=0x0104, offset)` in `BinaryXml::unknown_chunks`.
///
/// Mirrored from `droidsaw-apk/tests/adversarial.rs`
/// `build_axml_manifest_with_0x0104` so the top-side regression sits
/// on the same byte stream the apk-side regression already covers.
#[allow(clippy::cast_possible_truncation)]
fn build_axml_manifest_with_0x0104() -> Vec<u8> {
    let strings: [&str; 3] = ["manifest", "package", "com.example.lenient"];

    let mut body: Vec<u8> = Vec::new();
    let mut offsets: Vec<u32> = Vec::new();
    for s in &strings {
        offsets.push(body.len() as u32);
        let bytes = s.as_bytes();
        body.push(bytes.len() as u8);
        body.push(bytes.len() as u8);
        body.extend_from_slice(bytes);
        body.push(0);
    }
    while !body.len().is_multiple_of(4) {
        body.push(0);
    }

    let header_size: u16 = 28;
    let offset_table_bytes: u32 = (offsets.len() as u32) * 4;
    let strings_start: u32 = u32::from(header_size) + offset_table_bytes;
    let chunk_size_strpool: u32 = strings_start + body.len() as u32;

    let mut out = Vec::new();
    // Container header: magic + total file size (filled in below).
    out.extend_from_slice(&0x0008_0003_u32.to_le_bytes());
    let total_size_offset = out.len();
    out.extend_from_slice(&0_u32.to_le_bytes());

    // String pool.
    out.extend_from_slice(&0x0001_u16.to_le_bytes()); // STRING_POOL
    out.extend_from_slice(&header_size.to_le_bytes());
    out.extend_from_slice(&chunk_size_strpool.to_le_bytes());
    out.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes()); // style_count
    out.extend_from_slice(&(1_u32 << 8).to_le_bytes()); // flags = UTF-8
    out.extend_from_slice(&strings_start.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes()); // styles_start
    for o in &offsets {
        out.extend_from_slice(&o.to_le_bytes());
    }
    out.extend_from_slice(&body);

    // Unknown chunk 0x0104 (8-byte header, no body).
    out.extend_from_slice(&0x0104_u16.to_le_bytes()); // chunk_type
    out.extend_from_slice(&8_u16.to_le_bytes()); // header_size
    out.extend_from_slice(&8_u32.to_le_bytes()); // chunk_size

    // START_ELEMENT <manifest package="com.example.lenient">.
    let attr_count: u16 = 1;
    let start_chunk_size: u32 = 36 + 20 * u32::from(attr_count);
    out.extend_from_slice(&0x0102_u16.to_le_bytes()); // START_ELEMENT
    out.extend_from_slice(&16_u16.to_le_bytes()); // header_size
    out.extend_from_slice(&start_chunk_size.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes()); // line_number
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // comment
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // ns_idx = -1
    out.extend_from_slice(&0_u32.to_le_bytes()); // name_idx = 0 → "manifest"
    out.extend_from_slice(&0x0014_0014_u32.to_le_bytes()); // attribute_start | attribute_size
    out.extend_from_slice(&attr_count.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());

    // Attribute: ns="" name="package" value="com.example.lenient" type=STRING.
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // ns
    out.extend_from_slice(&1_u32.to_le_bytes()); // name = string[1]
    out.extend_from_slice(&2_u32.to_le_bytes()); // raw_value = string[2]
    out.extend_from_slice(&8_u16.to_le_bytes()); // size
    out.push(0); // res0
    out.push(0x03); // TYPE_STRING
    out.extend_from_slice(&2_u32.to_le_bytes()); // data = string index 2

    // END_ELEMENT.
    out.extend_from_slice(&0x0103_u16.to_le_bytes());
    out.extend_from_slice(&16_u16.to_le_bytes());
    out.extend_from_slice(&24_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());

    let total_size = out.len() as u32;
    out[total_size_offset..total_size_offset + 4].copy_from_slice(&total_size.to_le_bytes());

    out
}

/// Minimal APK with the synthetic AXML at `AndroidManifest.xml`. No
/// dex / no native libs — the top-side `manifest` tool only consumes
/// the manifest stream, so a single-entry zip is the smallest fixture
/// that exercises the path end-to-end.
fn write_apk_with_axml(test_tag: &str, axml: &[u8]) -> std::path::PathBuf {
    let pid = std::process::id();
    let path = std::env::temp_dir()
        .join(format!("manifest-lenient-{pid}-{test_tag}.apk"));
    let file = std::fs::File::create(&path).expect("create tempfile");
    let mut zw = ZipWriter::new(file);
    let opts: SimpleFileOptions = SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Stored);
    zw.start_file("AndroidManifest.xml", opts).expect("start entry");
    zw.write_all(axml).expect("write axml");
    zw.finish().expect("finalize zip");
    path
}

#[test]
fn manifest_lenient_default_recovers_from_chunk_0x0104() {
    // Without the guard this returned `MCP error -32603` on the corresponding
    // real APKs (American Airlines, Chipotle). With the guard the default
    // (lenient) path returns a parsed manifest plus `_meta.warnings`.
    let axml = build_axml_manifest_with_0x0104();
    let path = write_apk_with_axml("default_lenient", &axml);

    let ctx = CrossLayerContext::parse(&path, None).expect("ctx parse");
    let value = manifest_with_config(&ctx, &ParseConfig::lenient())
        .expect("lenient manifest must recover from 0x0104");

    // Manifest fields recovered from the post-skip START_ELEMENT.
    let pkg = value
        .get("manifest")
        .and_then(|m| m.get("package"))
        .and_then(|p| p.as_str())
        .expect("manifest.package recovered");
    assert_eq!(pkg, "com.example.lenient");

    // _meta.warnings populated with the skipped chunk.
    let warnings = value
        .get("_meta")
        .and_then(|m| m.get("warnings"))
        .and_then(|w| w.as_array())
        .expect("_meta.warnings present in lenient mode");
    assert_eq!(warnings.len(), 1, "exactly one chunk skipped");
    let w0 = &warnings[0];
    assert_eq!(
        w0.get("chunk_type").and_then(|s| s.as_str()),
        Some("0x0104"),
        "warning identifies the marker"
    );
    assert!(
        w0.get("offset").and_then(|n| n.as_u64()).is_some(),
        "warning carries offset"
    );
    assert!(
        w0.get("note")
            .and_then(|s| s.as_str())
            .is_some_and(|n| n.contains("commercial-obfuscator")),
        "0x0104 warning routes to the audit-side finding name"
    );

    let _ = std::fs::remove_file(&path);
}

#[test]
fn manifest_strict_opt_in_still_errors_on_chunk_0x0104() {
    // Callers that explicitly opt back into strict (MCP `strict: true`
    // or CLI direct invocation of `manifest_with_config(_, strict)`)
    // must still surface the unknown chunk as an error. This pins the
    // exit valve so the lenient default cannot silently swallow
    // structural violations from callers that depend on detecting them.
    let axml = build_axml_manifest_with_0x0104();
    let path = write_apk_with_axml("strict_optin", &axml);

    let ctx = CrossLayerContext::parse(&path, None).expect("ctx parse");
    let err = manifest_with_config(&ctx, &ParseConfig::strict())
        .expect_err("strict mode must surface chunk 0x0104 as Err");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("0x0104") || msg.to_lowercase().contains("unknown"),
        "strict err identifies the unknown chunk: {msg}"
    );

    let _ = std::fs::remove_file(&path);
}

#[test]
fn manifest_no_warnings_field_when_unknown_chunks_empty() {
    // Counterfactual: a clean AXML (one not carrying 0x0104) must not
    // gain a `_meta.warnings` field even under default-lenient. Pins
    // the "no decay" gauge — `_meta.warnings` only fires when something
    // was actually skipped, so its presence is load-bearing on the
    // LLM-caller's prompt context.
    //
    // Simulate the clean-input path by constructing the AXML without
    // the 0x0104 chunk and re-parsing. Easiest route: take the
    // synthetic AXML, strip the 8-byte 0x0104 chunk, fix up the
    // container size header. Done inline here so the test surface
    // doesn't grow a second byte-builder.
    let mut axml = build_axml_manifest_with_0x0104();
    // Locate the 0x0104 chunk header (byte sequence `04 01 08 00 08 00 00 00`)
    // and excise the 8 header bytes. Container's leading 8-byte header is
    // `magic + total_size`, so the search is bounded.
    let needle: [u8; 8] = [0x04, 0x01, 0x08, 0x00, 0x08, 0x00, 0x00, 0x00];
    let pos = axml
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("0x0104 chunk header locatable");
    axml.drain(pos..pos + needle.len());
    // Fix up total file size (offset 4..8).
    let new_total = axml.len() as u32;
    axml[4..8].copy_from_slice(&new_total.to_le_bytes());

    let path = write_apk_with_axml("no_warnings_clean", &axml);
    let ctx = CrossLayerContext::parse(&path, None).expect("ctx parse");
    let value = manifest_with_config(&ctx, &ParseConfig::lenient())
        .expect("clean AXML must parse");

    let meta = value.get("_meta").expect("_meta present");
    assert!(
        meta.get("warnings").is_none(),
        "no _meta.warnings on clean input — got {meta}",
    );
    assert!(
        meta.get("lenient_recovery").is_none(),
        "no lenient_recovery flag when nothing was recovered"
    );

    let _ = std::fs::remove_file(&path);
}

#[test]
fn audit_emits_commercial_obfuscator_finding_on_chunk_0x0104() {
    // The audit-side enrichment in `collect_apk_findings`: when the
    // manifest's lenient parse returns a non-empty `unknown_chunks`
    // including `chunk_type == 0x0104`, exactly one
    // `COMMERCIAL_OBFUSCATOR_DETECTED` finding is emitted (Info
    // severity, Layer::Apk, detail names the offset).
    let axml = build_axml_manifest_with_0x0104();
    let path = write_apk_with_axml("audit_finding", &axml);

    let ctx = CrossLayerContext::parse(&path, None).expect("ctx parse");
    let findings = droidsaw::commands::collect_findings(&ctx, 4.5)
        .expect("collect_findings must succeed");

    let cob: Vec<_> = findings
        .iter()
        .filter(|f| f.id == "COMMERCIAL_OBFUSCATOR_DETECTED")
        .collect();
    assert_eq!(
        cob.len(),
        1,
        "exactly one COMMERCIAL_OBFUSCATOR_DETECTED on a single 0x0104 chunk; got {} \
         (all findings: {:?})",
        cob.len(),
        findings.iter().map(|f| &f.id).collect::<Vec<_>>()
    );
    let f = cob[0];
    assert_eq!(f.severity, droidsaw_common::Severity::Info);
    assert_eq!(f.layer, droidsaw_common::Layer::Apk);
    assert!(
        f.detail.contains("0x0104"),
        "detail names the chunk: {}",
        f.detail
    );
    assert!(
        f.detail.contains("offset"),
        "detail names the offset: {}",
        f.detail
    );

    let _ = std::fs::remove_file(&path);
}
