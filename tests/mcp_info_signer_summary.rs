//! Regression test for the `signer_summary` field on
//! `mcp__droidsaw__info` output.
//!
//! Acceptance gates:
//!   1. `info` output includes a `signer_summary` array; each entry
//!      has `subject_cn`, `sha256_fingerprint`, `not_before`,
//!      `not_after`, `signing_scheme`.
//!   2. For a debug-cert APK, `subject_cn` is `"Android Debug"`
//!      (or equivalent); `sha256_fingerprint` is a 64-char hex string.
//!   3. For an unsigned APK, `signer_summary` is an empty array.
//!   4. Integration shape: build it from a synthetic `SigningInfo`,
//!      assert the JSON shape directly.
//!
//! Direct-validator tests against synthetic `SigningInfo` are sufficient
//! because the actual signing parser (`Apk::signing_info`) is exercised
//! by `droidsaw-apk/tests/v1_pkcs7_sigverify.rs` already. This crate's
//! responsibility is the projection shape only.

use droidsaw::commands::{build_signer_summary, resolve_signer_summary};
use droidsaw_apk::signing::{CertInfo, SignatureValidity, SignerInfo, SigningInfo, SigningScheme};
use droidsaw_apk::Apk;

// ── helpers ──────────────────────────────────────────────────────────

/// Both `CertInfo::sha256_fingerprint` and `SignerInfo::cert_sha256` are
/// emitted by the apk crate as 32 uppercase-hex byte groups joined by
/// `:` (the keytool / `apksigner` convention) — 95 chars total. Accept
/// either that or a plain 64-char hex string for forward compatibility
/// if the format ever changes.
fn assert_fingerprint_shape(fp: &str) {
    let stripped: String = fp.chars().filter(|c| *c != ':').collect();
    assert_eq!(
        stripped.len(),
        64,
        "after stripping `:`, SHA-256 fingerprint must be 64 hex chars; got {fp:?}",
    );
    assert!(
        stripped.chars().all(|c| c.is_ascii_hexdigit()),
        "fingerprint must be hex after stripping `:`; got {fp:?}",
    );
}

fn synthetic_v1_cert() -> CertInfo {
    CertInfo {
        subject: "CN=Android Debug,O=Android,C=US".to_string(),
        issuer: "CN=Android Debug,O=Android,C=US".to_string(),
        serial: "01".to_string(),
        not_before: "2020-01-01T00:00:00Z".to_string(),
        not_after: "2050-01-01T00:00:00Z".to_string(),
        key_algorithm: "RSA".to_string(),
        key_size_bits: 2048,
        signature_algorithm: "SHA256withRSA".to_string(),
        // Existing apk-crate format: 32 uppercase-hex bytes joined by
        // `:` (keytool / `apksigner` shape). Identical convention is
        // used for both `CertInfo::sha256_fingerprint` and
        // `SignerInfo::cert_sha256`.
        sha256_fingerprint:
            "A1:B2:C3:D4:E5:F6:07:18:29:3A:4B:5C:6D:7E:8F:90:\
             A1:B2:C3:D4:E5:F6:07:18:29:3A:4B:5C:6D:7E:8F:90"
                .replace([' ', '\n'], ""),
        rsa_modulus: vec![],
        rsa_exponent: vec![0x01, 0x00, 0x01],
        ec_curve: String::new(),
        not_before_system: None,
        not_after_system: None,
    }
}

fn synthetic_v2_signer() -> SignerInfo {
    SignerInfo {
        scheme: SigningScheme::V2,
        digest_algorithms: vec!["SHA-256".to_string()],
        signature_algorithms: vec!["RSA-PSS".to_string()],
        cert_sha256: Some(
            "DE:AD:BE:EF:CA:FE:F0:0D:01:23:45:67:89:AB:CD:EF:\
             01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF"
                .replace([' ', '\n'], ""),
        ),
        digest_value: vec![0u8; 32],
        digest_algorithm_id: 0x0103,
        content_digests: vec![],
        public_key_algorithm: "RSA".to_string(),
        public_key_size_bits: 2048,
        public_key_rsa_modulus: vec![],
        public_key_rsa_exponent: vec![],
        public_key_ec_curve: String::new(),
        public_key_ec_point: vec![],
        public_key_dsa_spki: vec![],
        signed_data_bytes: vec![],
        signatures: vec![],
        signature_results: vec![],
        signature_verified: SignatureValidity::Valid,
        rotation_lineage: vec![],
        cert_chain_verification: None,
        rotation_lineage_verification: None,
    }
}

// ── shape gates ──────────────────────────────────────────────────────

#[test]
fn unsigned_apk_yields_empty_summary() {
    // No v1 cert, no v2/v3 signers.
    let sig = SigningInfo::default();
    let out = build_signer_summary(&sig);
    assert!(
        out.is_empty(),
        "unsigned APK must produce empty signer_summary; got {out:?}",
    );
}

#[test]
fn v1_signer_emits_full_fidelity_entry() {
    let mut sig = SigningInfo::default();
    sig.v1_cert = Some(synthetic_v1_cert());
    sig.v1_self_signed = true;

    let out = build_signer_summary(&sig);
    assert_eq!(out.len(), 1, "exactly one v1 entry expected; got {out:?}");
    let entry = &out[0];
    assert_eq!(entry["signing_scheme"], "v1");
    assert_eq!(entry["subject_cn"], "Android Debug");
    assert_eq!(entry["subject_o"], "android");
    let fp = entry["sha256_fingerprint"].as_str().expect("fingerprint string");
    assert_fingerprint_shape(fp);
    assert_eq!(entry["not_before"], "2020-01-01T00:00:00Z");
    assert_eq!(entry["not_after"], "2050-01-01T00:00:00Z");
}

#[test]
fn v2_signer_emits_null_subject_and_validity_fields() {
    let mut sig = SigningInfo::default();
    sig.v2_present = true;
    sig.signers.push(synthetic_v2_signer());

    let out = build_signer_summary(&sig);
    assert_eq!(out.len(), 1);
    let entry = &out[0];
    assert_eq!(entry["signing_scheme"], "v2");
    assert!(entry["subject_cn"].is_null(), "v2 cannot surface subject DN");
    assert!(entry["subject_o"].is_null());
    assert!(entry["not_before"].is_null());
    assert!(entry["not_after"].is_null());
    let fp = entry["sha256_fingerprint"].as_str().expect("v2 cert_sha256");
    assert_fingerprint_shape(fp);
}

#[test]
fn mixed_v1_v2_v3_emits_one_entry_per_block() {
    let mut sig = SigningInfo::default();
    sig.v1_cert = Some(synthetic_v1_cert());
    sig.v2_present = true;
    sig.v3_present = true;
    let mut v2 = synthetic_v2_signer();
    v2.scheme = SigningScheme::V2;
    let mut v3 = synthetic_v2_signer();
    v3.scheme = SigningScheme::V3;
    sig.signers.push(v2);
    sig.signers.push(v3);

    let out = build_signer_summary(&sig);
    assert_eq!(out.len(), 3, "v1 + v2 + v3 = 3 entries; got {out:?}");
    assert_eq!(out[0]["signing_scheme"], "v1");
    assert_eq!(out[1]["signing_scheme"], "v2");
    assert_eq!(out[2]["signing_scheme"], "v3");
}

#[test]
fn v1_subject_without_o_field_emits_null_subject_o() {
    let mut cert = synthetic_v1_cert();
    cert.subject = "CN=Solo CN".to_string();
    let mut sig = SigningInfo::default();
    sig.v1_cert = Some(cert);

    let out = build_signer_summary(&sig);
    assert_eq!(out[0]["subject_cn"], "Solo CN");
    assert!(out[0]["subject_o"].is_null());
}

#[test]
fn v1_subject_without_cn_emits_null_subject_cn() {
    // Conservative: a malformed cert subject missing CN should not panic
    // and should not lie. `subject_cn` is `null`; the entry still
    // surfaces fingerprint + validity for the operator's eye.
    let mut cert = synthetic_v1_cert();
    cert.subject = "O=Anonymous,C=US".to_string();
    let mut sig = SigningInfo::default();
    sig.v1_cert = Some(cert);

    let out = build_signer_summary(&sig);
    assert!(out[0]["subject_cn"].is_null());
    assert_eq!(out[0]["subject_o"], "anonymous");
    assert!(!out[0]["sha256_fingerprint"].as_str().unwrap().is_empty());
}

// ── resolve_signer_summary (status field) ────────────────────────────

#[test]
fn resolve_signer_summary_returns_ok_status_for_unsigned_apk() {
    // empty_for_testing() leaves v1_signing_cert = None and resources_arsc
    // empty; signing_info() takes the `SigningInfo::default()` branch and
    // succeeds. Status should be "ok" with an empty summary — distinct
    // from the "parse_failed" branch.
    let apk = Apk::empty_for_testing();
    // empty_for_testing seeds path = "test.apk" which won't exist on
    // disk; signing_info_inner does `std::fs::read(&self.path)` and
    // therefore errors. That's the "parse_failed" path; for the "ok"
    // case we need a real file. Synthesize an empty file and patch
    // the path.
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("unsigned.apk");
    std::fs::write(&path, b"").expect("write empty apk placeholder");
    let mut apk = apk;
    apk.path = path.to_string_lossy().into_owned();

    let (summary, status) = resolve_signer_summary(&apk);
    assert_eq!(
        status, "ok",
        "unsigned-but-readable APK ⇒ status=ok, empty summary; got {summary:?}",
    );
    assert!(summary.is_empty(), "no signing blocks ⇒ empty summary");
}

#[test]
fn resolve_signer_summary_returns_parse_failed_when_apk_unreadable() {
    // signing_info_inner calls std::fs::read(&self.path); a nonexistent
    // path forces an Err which apk_info() must translate to the
    // "parse_failed" status rather than swallowing into "ok".
    let mut apk = Apk::empty_for_testing();
    apk.path = "/nonexistent/droidsaw/test-vector/should-not-exist.apk".into();

    let (summary, status) = resolve_signer_summary(&apk);
    assert_eq!(
        status, "parse_failed",
        "unreadable APK ⇒ status=parse_failed",
    );
    assert!(
        summary.is_empty(),
        "parse_failed must still surface an empty summary, not stale data",
    );
}
