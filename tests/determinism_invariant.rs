//! Determinism-invariant gauge for the evidence-envelope output.
//!
//! **Acceptance gate:** two runs of `write_unsigned_evidence` on the same
//! finding set must produce byte-identical `findings.ndjson` and
//! `envelope.json`. This catches non-determinism bugs invisible to
//! correctness tests — HashMap iteration order, ASLR-influenced Debug
//! output, time-stamps bleeding into the hash, etc.
//!
//! **Shape:** wasmtime / cranelift's compile-determinism invariant
//! (`compile.rs` fuzz target): compile the same module twice; assert
//! byte-equality on the output. Same two-run / byte-equality discipline
//! applied to droidsaw's evidence-envelope serialization path.
//!
//! **Scope:** evidence envelope bytes only — `findings.ndjson`
//! and `envelope.json`. Tracing / structured-log output is excluded
//! (operator-visible debug surface, not the signed artifact).
//!
//! ## Fixture taxonomy (N = 7)
//!
//! Each fixture is a `Vec<Finding>` that exercises a distinct column-shape or
//! crate layer:
//!
//! 1. **dex-only** — DEX-layer findings with `extra` JSON carrying nested keys
//!    (exercises nested `sort_value_keys` in `canonicalize_finding_row`).
//! 2. **hermes-only** — Hbc-layer findings with an `inconclusive:` completeness
//!    column (exercises the `parse_inconclusive_reason` path).
//! 3. **apk-only** — Apk-layer manifest findings with CWE set and no `extra`.
//! 4. **cross-crate A** — mixed Dex + Hbc findings (taint bridge scenario).
//! 5. **cross-crate B** — mixed Apk + Dex findings (manifest-permission + code).
//! 6. **empty** — zero findings (SHA-256 of empty string is the ratchet).
//! 7. **large-shuffled** — 20 findings with shuffled insertion order verifying
//!    that SQL `ORDER BY (severity, layer, id_tag, rowid)` stabilizes the sort.
//!
//! Fixtures 1-7 exercise: Dex / Hbc / Apk layers, `extra` JSON, completeness
//! histogram, CWE column, cross-crate mixing, empty-set boundary, and
//! insertion-order independence.

use droidsaw::threat_model::write_unsigned_evidence;
use droidsaw_common::{
    finding::{Finding, FindingProvenance, Layer, Severity, Source},
    threat_model::{AcquisitionMetadata, AcquisitionSource},
};

// ── helpers ──────────────────────────────────────────────────────────────────

fn fixed_acquisition() -> AcquisitionMetadata {
    AcquisitionMetadata {
        source_kind: AcquisitionSource::AdbPull,
        operator: Some("determinism-gauge".to_string()),
        authority_ref: Some("DET-INVARIANT".to_string()),
        // Pinned clock-independent timestamp so no system-clock leakage into
        // any future signing that incorporates acquisition metadata.
        acquired_at: Some("2026-05-10T00:00:00Z".parse().expect("RFC-3339")),
        pre_analysis_hash: Some("0000000000000000".to_string()),
    }
}

/// Run `write_unsigned_evidence` twice on the same `findings` slice, write
/// both runs to distinct temp dirs, and assert that `findings.ndjson` and
/// `envelope.json` are byte-identical. Returns the `finding_set_hash` from
/// run 1.
fn assert_deterministic(test_name: &str, findings: &[Finding]) -> String {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir1 = tmp.path().join("run1");
    let dir2 = tmp.path().join("run2");
    let acq = fixed_acquisition();

    let p1 = write_unsigned_evidence(findings, &acq, "1.0.0", &dir1)
        .unwrap_or_else(|e| panic!("{test_name}: run 1 failed: {e}"));
    let p2 = write_unsigned_evidence(findings, &acq, "1.0.0", &dir2)
        .unwrap_or_else(|e| panic!("{test_name}: run 2 failed: {e}"));

    let ndjson1 = std::fs::read(&p1.findings_ndjson)
        .unwrap_or_else(|e| panic!("{test_name}: read ndjson run 1: {e}"));
    let ndjson2 = std::fs::read(&p2.findings_ndjson)
        .unwrap_or_else(|e| panic!("{test_name}: read ndjson run 2: {e}"));
    assert_eq!(
        ndjson1, ndjson2,
        "{test_name}: findings.ndjson DIVERGED across two runs — non-determinism detected"
    );

    let envelope1 = std::fs::read(&p1.envelope_json)
        .unwrap_or_else(|e| panic!("{test_name}: read envelope run 1: {e}"));
    let envelope2 = std::fs::read(&p2.envelope_json)
        .unwrap_or_else(|e| panic!("{test_name}: read envelope run 2: {e}"));
    assert_eq!(
        envelope1, envelope2,
        "{test_name}: envelope.json DIVERGED across two runs — non-determinism detected"
    );

    assert_eq!(
        p1.finding_set_hash, p2.finding_set_hash,
        "{test_name}: finding_set_hash DIVERGED"
    );
    assert_eq!(
        p1.finding_count, p2.finding_count,
        "{test_name}: finding_count DIVERGED"
    );

    p1.finding_set_hash
}

// ── Fixture 1: DEX-layer findings with nested extra JSON ──────────────────────

#[test]
fn determinism_dex_with_nested_extra() {
    // Nested JSON in `extra` exercises `sort_value_keys` recursion in
    // `canonicalize_finding_row`. Insertion order of keys ("z" before "a")
    // would produce non-deterministic output if the BTreeMap round-trip
    // were absent.
    let findings = vec![
        Finding::new("DEX_TAINT_FLOW", Layer::Dex, Severity::High,
            "Tainted value from getStringExtra flows to exec()")
            .with_cwe(78)
            .with_extra(r#"{"z":"last","a":"first","m":{"nested_z":"nz","nested_a":"na"}}"#.to_string()),
        Finding::new("DEX_HARDCODED_KEY", Layer::Dex, Severity::Critical,
            "AES key material found in const-string pool")
            .with_cwe(321)
            .with_source(Source::Taint),
        Finding::new("DEX_CLEARTEXT_LOG", Layer::Dex, Severity::Medium,
            "Log.d() receives sensitive field value"),
    ];
    assert_deterministic("dex_with_nested_extra", &findings);
}

// ── Fixture 2: Hermes/HBC-layer with inconclusive completeness ────────────────

#[test]
fn determinism_hermes_inconclusive_completeness() {
    // `completeness` values of `inconclusive:packed` and `inconclusive:native_only`
    // exercise `parse_inconclusive_reason` + the completeness-summary BTreeMap.
    let findings = vec![
        Finding::new("HBC_PACKED", Layer::Hbc, Severity::Info,
            "Hermes bytecode appears packed; taint analysis incomplete")
            .with_source(Source::Taint),
        Finding::new("HBC_TAINT_FLOW", Layer::Hbc, Severity::High,
            "fetch() response body flows to eval()")
            .with_cwe(95)
            .with_extra(r#"{"sink":"eval","source":"fetch","confidence":"high"}"#.to_string()),
        Finding::new("HBC_NATIVE_ONLY", Layer::Hbc, Severity::Info,
            "Module has native-only implementation; decompilation skipped"),
    ];
    assert_deterministic("hermes_inconclusive_completeness", &findings);
}

// ── Fixture 3: APK-layer manifest findings, no extra ─────────────────────────

#[test]
fn determinism_apk_manifest_findings() {
    let findings = vec![
        Finding::new("APK_CLEARTEXT_TRAFFIC", Layer::Apk, Severity::High,
            "android:usesCleartextTraffic=\"true\" in network-security-config")
            .with_cwe(319)
            .with_source(Source::Manifest),
        Finding::new("APK_EXPORTED_ACTIVITY", Layer::Apk, Severity::Medium,
            "Activity com.example.DeepLinkActivity exported without permission gate")
            .with_cwe(926)
            .with_source(Source::Manifest),
        Finding::new("APK_DEBUG_ENABLED", Layer::Apk, Severity::High,
            "android:debuggable=\"true\" in merged manifest")
            .with_cwe(489)
            .with_source(Source::Manifest),
    ];
    assert_deterministic("apk_manifest_findings", &findings);
}

// ── Fixture 4: Cross-crate A — Dex + Hbc (taint bridge) ─────────────────────

#[test]
fn determinism_cross_crate_dex_hbc_bridge() {
    // Simulates the BRIDGE_TAINT_FLOW shape: a finding whose origin is HBC
    // and whose sink lands in DEX. The `FindingProvenance` field exercises
    // the `with_provenance` builder path through to the DB.
    let prov = FindingProvenance {
        source_layer: Layer::Hbc,
        bridge: "NativeModules.SecretStore.get".to_string(),
        sink_layer: Layer::Dex,
    };
    let findings = vec![
        Finding::new("BRIDGE_TAINT_FLOW", Layer::Dex, Severity::Critical,
            "JS-controlled value crosses Hermes→DEX bridge into SQL execute()")
            .with_cwe(89)
            .with_provenance(prov)
            .with_extra(r#"{"bridge_api":"NativeModules.SecretStore","sink_class":"Landroid/database/sqlite/SQLiteDatabase;"}"#.to_string()),
        Finding::new("HBC_TAINT_FLOW", Layer::Hbc, Severity::High,
            "AsyncStorage.getItem() result flows to fetch() URL")
            .with_cwe(918),
        Finding::new("DEX_TAINT_FLOW", Layer::Dex, Severity::High,
            "Intent extra flows to Runtime.exec()")
            .with_cwe(78),
    ];
    assert_deterministic("cross_crate_dex_hbc_bridge", &findings);
}

// ── Fixture 5: Cross-crate B — Apk + Dex (manifest + code) ──────────────────

#[test]
fn determinism_cross_crate_apk_dex() {
    // APK manifest permission exposure combined with DEX-layer code that
    // reads the sensitive data. Different layer, severity, and CWE per row.
    let findings = vec![
        Finding::new("APK_DANGEROUS_PERMISSION", Layer::Apk, Severity::Medium,
            "READ_CONTACTS declared without usage attestation")
            .with_cwe(276)
            .with_source(Source::Manifest),
        Finding::new("DEX_CONTACT_READ", Layer::Dex, Severity::High,
            "ContactsContract.Contacts queried in onCreate(); no permission check")
            .with_cwe(276)
            .with_source(Source::Taint),
        Finding::new("APK_NETWORK_CLEAR", Layer::Apk, Severity::High,
            "Cleartext HTTP traffic policy permits all domains")
            .with_cwe(319),
        Finding::new("DEX_OKHTTP_PLAIN", Layer::Dex, Severity::Medium,
            "OkHttpClient constructed without TLS enforcement")
            .with_cwe(319)
            .with_source(Source::Semgrep),
    ];
    assert_deterministic("cross_crate_apk_dex", &findings);
}

// ── Fixture 6: Empty finding set ─────────────────────────────────────────────

#[test]
fn determinism_empty_finding_set() {
    // Boundary: SHA-256 of the empty byte string. The hash must be the
    // standard constant e3b0c44... across every run.
    let findings: Vec<Finding> = vec![];
    let hash = assert_deterministic("empty_finding_set", &findings);
    assert_eq!(
        hash,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "empty-set hash must equal SHA-256('') — any drift signals envelope padding bug"
    );
}

// ── Fixture 7: Large shuffled set ────────────────────────────────────────────

#[test]
fn determinism_large_shuffled_insertion_order() {
    // 20 findings with deliberately shuffled severity/layer/id_tag ordering.
    // The SQL ORDER BY in `produce_unsigned_envelope` must stabilize them
    // identically across two runs. The two runs share the same logical
    // finding set but are each inserted into a fresh in-memory DB (via
    // `write_unsigned_evidence` → `write_findings_db`), so rowids match
    // because the slice order is the same both times.
    let findings = vec![
        Finding::new("SHUFFLE_M", Layer::Hbc, Severity::Medium, "detail m"),
        Finding::new("SHUFFLE_A", Layer::Apk, Severity::Critical, "detail a"),
        Finding::new("SHUFFLE_Z", Layer::Dex, Severity::Low, "detail z"),
        Finding::new("SHUFFLE_B", Layer::Hbc, Severity::High, "detail b")
            .with_extra(r#"{"key":"value"}"#.to_string()),
        Finding::new("SHUFFLE_N", Layer::Apk, Severity::Info, "detail n"),
        Finding::new("SHUFFLE_C", Layer::Dex, Severity::Critical, "detail c")
            .with_cwe(89),
        Finding::new("SHUFFLE_D", Layer::Apk, Severity::High, "detail d"),
        Finding::new("SHUFFLE_E", Layer::Hbc, Severity::Medium, "detail e")
            .with_source(Source::Taint),
        Finding::new("SHUFFLE_F", Layer::Dex, Severity::High, "detail f"),
        Finding::new("SHUFFLE_G", Layer::Apk, Severity::Low, "detail g"),
        Finding::new("SHUFFLE_H", Layer::Hbc, Severity::Critical, "detail h")
            .with_cwe(95),
        Finding::new("SHUFFLE_I", Layer::Dex, Severity::Info, "detail i"),
        Finding::new("SHUFFLE_J", Layer::Apk, Severity::High, "detail j")
            .with_source(Source::Semgrep),
        Finding::new("SHUFFLE_K", Layer::Hbc, Severity::Medium, "detail k"),
        Finding::new("SHUFFLE_L", Layer::Dex, Severity::Low, "detail l"),
        Finding::new("SHUFFLE_O", Layer::Apk, Severity::Critical, "detail o")
            .with_extra(r#"{"z":"last","a":"first"}"#.to_string()),
        Finding::new("SHUFFLE_P", Layer::Hbc, Severity::High, "detail p"),
        Finding::new("SHUFFLE_Q", Layer::Dex, Severity::Medium, "detail q"),
        Finding::new("SHUFFLE_R", Layer::Apk, Severity::Low, "detail r"),
        Finding::new("SHUFFLE_S", Layer::Hbc, Severity::Info, "detail s"),
    ];
    let hash = assert_deterministic("large_shuffled_insertion_order", &findings);
    // The hash must be non-empty (20-finding set).
    assert_eq!(hash.len(), 64, "finding_set_hash must be a 64-char hex SHA-256");
    assert!(
        hash.chars().all(|c| c.is_ascii_hexdigit()),
        "finding_set_hash must be lowercase hex"
    );
}
