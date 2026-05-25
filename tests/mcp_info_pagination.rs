//! Regression test for `apk_info` pagination.
//!
//! Acceptance gate: the `apk_info` MCP response payload must stay
//! < 16 KB JSON even when the underlying APK produces an adversarial
//! number of findings (the ADP audit produced 237 findings → 95,873
//! chars inline).
//! The response carries `severity_summary` + `top_findings` (capped at
//! `APK_INFO_TOP_FINDINGS_CAP`) instead of the full inline `findings`
//! array; the queryable form lives behind `audit` + `query`.
//!
//! Test plan: synthesize a 237-finding workload, build the response
//! shape directly via `build_apk_info_response` (no APK parse / no
//! collect_apk_findings invocation needed; the test pins the response
//! shape, not the analysis pipeline), assert:
//!   1. payload size < 16 KB
//!   2. no `findings: [...]` field on the response (the inline array is gone)
//!   3. `severity_summary` exists + counts match
//!   4. `top_findings` exists + is capped at 5
//!   5. only Critical+High findings appear in `top_findings`

use droidsaw::commands::{build_apk_info_response, ApkInfoContext, APK_INFO_TOP_FINDINGS_CAP};
use droidsaw_common::{Finding, Layer, Severity};

fn synthesize_237_findings() -> Vec<Finding> {
    // Mix of severities matching roughly the ADP shape:
    // ~20 Critical, ~40 High, ~80 Medium, ~80 Low, ~17 Informational.
    let mut findings = Vec::with_capacity(237);
    let detail_padding = "x".repeat(300);
    for i in 0..20 {
        findings.push(
            Finding::new(
                format!("CRITICAL_{i:03}"),
                Layer::Apk,
                Severity::Critical,
                format!("critical finding #{i} {detail_padding}"),
            )
            .with_cwe(89),
        );
    }
    for i in 0..40 {
        findings.push(
            Finding::new(
                format!("HIGH_{i:03}"),
                Layer::Dex,
                Severity::High,
                format!("high finding #{i} {detail_padding}"),
            )
            .with_cwe(79),
        );
    }
    for i in 0..80 {
        findings.push(Finding::new(
            format!("MEDIUM_{i:03}"),
            Layer::Hbc,
            Severity::Medium,
            format!("medium finding #{i} {detail_padding}"),
        ));
    }
    for i in 0..80 {
        findings.push(Finding::new(
            format!("LOW_{i:03}"),
            Layer::Apk,
            Severity::Low,
            format!("low finding #{i} {detail_padding}"),
        ));
    }
    for i in 0..17 {
        findings.push(Finding::new(
            format!("INFO_{i:03}"),
            Layer::Apk,
            Severity::Info,
            format!("info finding #{i} {detail_padding}"),
        ));
    }
    assert_eq!(findings.len(), 237, "matches the ADP regression shape");
    findings
}

#[test]
fn response_payload_stays_under_16kb_on_237_findings() {
    let findings = synthesize_237_findings();
    let response = build_apk_info_response(
        ApkInfoContext {
            path: "/path/to/adp.apk",
            package: Some("com.example.adp".to_string()),
            version_name: Some("1.2.3".to_string()),
            hbc_present: false,
            dex_count: 2,
            native_lib_abis: vec!["arm64-v8a".to_string(), "armeabi-v7a".to_string()],
            dex_entries: &[],
            signer_summary: vec![], signer_summary_status: "ok",
        },
        &findings,
    );
    let serialized = serde_json::to_string(&response).expect("serialize");

    // ADP's without the guard payload was 95,873 chars. With the guard must be ≪ 16 KB
    // even on the same finding count.
    assert!(
        serialized.len() < 16 * 1024,
        "apk_info response should be < 16 KB on adversarial 237-finding load; got {} bytes",
        serialized.len(),
    );
}

#[test]
fn response_drops_inline_findings_array() {
    let findings = synthesize_237_findings();
    let response = build_apk_info_response(
        ApkInfoContext {
            path: "/path/to/test.apk",
            package: None,
            version_name: None,
            hbc_present: false,
            dex_count: 1,
            native_lib_abis: vec![],
            dex_entries: &[],
            signer_summary: vec![], signer_summary_status: "ok",
        },
        &findings,
    );
    assert!(
        response.get("findings").is_none(),
        "the inline `findings: [...]` field must not appear; replaced by severity_summary + top_findings",
    );
}

#[test]
fn response_carries_severity_summary_with_correct_counts() {
    let findings = synthesize_237_findings();
    let response = build_apk_info_response(
        ApkInfoContext { path: "/p", package: None, version_name: None, hbc_present: false, dex_count: 0, native_lib_abis: vec![], dex_entries: &[], signer_summary: vec![], signer_summary_status: "ok", },
        &findings,
    );

    let summary = response
        .get("severity_summary")
        .and_then(|v| v.as_object())
        .expect("severity_summary present");
    assert_eq!(summary.get("Critical").and_then(|v| v.as_u64()), Some(20));
    assert_eq!(summary.get("High").and_then(|v| v.as_u64()), Some(40));
    assert_eq!(summary.get("Medium").and_then(|v| v.as_u64()), Some(80));
    assert_eq!(summary.get("Low").and_then(|v| v.as_u64()), Some(80));
    assert_eq!(summary.get("Info").and_then(|v| v.as_u64()), Some(17));
}

#[test]
fn response_caps_top_findings_at_constant() {
    let findings = synthesize_237_findings();
    let response = build_apk_info_response(
        ApkInfoContext { path: "/p", package: None, version_name: None, hbc_present: false, dex_count: 0, native_lib_abis: vec![], dex_entries: &[], signer_summary: vec![], signer_summary_status: "ok", },
        &findings,
    );
    let top = response
        .get("top_findings")
        .and_then(|v| v.as_array())
        .expect("top_findings present");
    assert_eq!(
        top.len(),
        APK_INFO_TOP_FINDINGS_CAP,
        "top_findings cap is the load-bearing size invariant; raising it requires re-validating the < 16 KB ceiling",
    );
}

#[test]
fn response_top_findings_are_critical_or_high_only() {
    let findings = synthesize_237_findings();
    let response = build_apk_info_response(
        ApkInfoContext { path: "/p", package: None, version_name: None, hbc_present: false, dex_count: 0, native_lib_abis: vec![], dex_entries: &[], signer_summary: vec![], signer_summary_status: "ok", },
        &findings,
    );
    let top = response
        .get("top_findings")
        .and_then(|v| v.as_array())
        .expect("top_findings present");
    for entry in top {
        let sev = entry.get("severity").and_then(|s| s.as_str()).unwrap_or("");
        assert!(
            matches!(sev, "Critical" | "High"),
            "top_findings should project critical/high only; saw {sev:?}",
        );
    }
}

#[test]
fn response_preserves_finding_count_field() {
    let findings = synthesize_237_findings();
    let response = build_apk_info_response(
        ApkInfoContext { path: "/p", package: None, version_name: None, hbc_present: false, dex_count: 0, native_lib_abis: vec![], dex_entries: &[], signer_summary: vec![], signer_summary_status: "ok", },
        &findings,
    );
    assert_eq!(
        response.get("finding_count").and_then(|v| v.as_u64()),
        Some(237),
        "finding_count must reflect the underlying total even though the inline array is gone",
    );
}

#[test]
fn response_with_zero_findings_still_carries_summary_keys() {
    let response = build_apk_info_response(
        ApkInfoContext { path: "/p", package: None, version_name: None, hbc_present: false, dex_count: 0, native_lib_abis: vec![], dex_entries: &[], signer_summary: vec![], signer_summary_status: "ok", },
        &[],
    );
    assert_eq!(response.get("finding_count").and_then(|v| v.as_u64()), Some(0));
    assert!(
        response.get("severity_summary").is_some(),
        "severity_summary must be present even when empty (BTreeMap projects to {{}})",
    );
    assert_eq!(
        response
            .get("top_findings")
            .and_then(|v| v.as_array())
            .map(|a| a.len()),
        Some(0),
    );
}

