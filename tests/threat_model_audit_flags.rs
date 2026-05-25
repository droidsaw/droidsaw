//! Integration tests for the threat-model audit CLI surface.
//!
//! Acceptance gates:
//!   - `--acquired-from / --operator / --case-ref / --acquired-at` parse into
//!     `AcquisitionMetadata`; absence ⇒ `None` (`unknown` for source_kind).
//!   - Parse failures (unknown `--acquired-from` kind, malformed RFC-3339 in
//!     `--acquired-at`) produce typed `Err`, never panic.
//!   - `--format unsigned-evidence --output <dir> <apk>` writes
//!     `envelope.json` + `findings.ndjson` with byte-identical reproducibility
//!     across two runs on the same input.

use droidsaw::threat_model::{parse_acquisition_metadata, ThreatModelError};
use droidsaw_common::threat_model::AcquisitionSource;

#[test]
fn parse_acquisition_metadata_all_none_yields_unknown() {
    let am = parse_acquisition_metadata(None, None, None, None).expect("None inputs OK");
    assert_eq!(am.source_kind, AcquisitionSource::Unknown);
    assert!(am.operator.is_none());
    assert!(am.authority_ref.is_none());
    assert!(am.acquired_at.is_none());
    assert!(am.pre_analysis_hash.is_none());
}

#[test]
fn parse_acquisition_metadata_round_trips_all_fields() {
    let am = parse_acquisition_metadata(
        Some("adb_pull"),
        Some("alice"),
        Some("CASE-42"),
        Some("2026-05-03T12:34:56Z"),
    )
    .expect("valid inputs");
    assert_eq!(am.source_kind, AcquisitionSource::AdbPull);
    assert_eq!(am.operator.as_deref(), Some("alice"));
    assert_eq!(am.authority_ref.as_deref(), Some("CASE-42"));
    let ts = am.acquired_at.expect("timestamp parsed");
    assert_eq!(ts.to_rfc3339_opts(chrono::SecondsFormat::Secs, true), "2026-05-03T12:34:56Z");
}

#[test]
fn parse_acquisition_metadata_recognizes_every_source_kind() {
    for (cli, expected) in [
        ("adb_pull", AcquisitionSource::AdbPull),
        ("file_upload", AcquisitionSource::FileUpload),
        ("download_url", AcquisitionSource::DownloadUrl),
        ("device_image", AcquisitionSource::DeviceImage),
        ("unknown", AcquisitionSource::Unknown),
    ] {
        let am = parse_acquisition_metadata(Some(cli), None, None, None).expect("known kind");
        assert_eq!(am.source_kind, expected, "{cli} should map to {expected:?}");
    }
}

#[test]
fn unknown_acquired_from_returns_typed_err_not_panic() {
    let err = parse_acquisition_metadata(Some("scp"), None, None, None)
        .expect_err("unknown kind must surface as Err");
    match err {
        ThreatModelError::InvalidValue { field, value } => {
            assert_eq!(field, "acquired-from");
            assert_eq!(value, "scp");
        }
        other => panic!("expected InvalidValue, got {other:?}"),
    }
}

#[test]
fn malformed_acquired_at_returns_typed_err_not_panic() {
    let err = parse_acquisition_metadata(None, None, None, Some("not-a-date"))
        .expect_err("malformed timestamp must surface as Err");
    match err {
        ThreatModelError::InvalidValue { field, value } => {
            assert_eq!(field, "acquired-at");
            assert!(value.starts_with("not-a-date"), "value should echo raw input, got: {value}");
        }
        other => panic!("expected InvalidValue, got {other:?}"),
    }
}

#[test]
fn write_unsigned_evidence_writes_three_files_and_summary() {
    use droidsaw::threat_model::write_unsigned_evidence;
    use droidsaw_common::{Finding, Layer, Severity};
    use droidsaw_common::threat_model::AcquisitionMetadata;

    let tmpdir = tempfile::tempdir().expect("tempdir");
    let out_dir = tmpdir.path().join("ev");

    let findings = vec![
        Finding::new("TM_A", Layer::Apk, Severity::High, "first row sample"),
        Finding::new("TM_B", Layer::Hbc, Severity::Critical, "second row sample"),
    ];
    let acq = AcquisitionMetadata::default();

    let paths = write_unsigned_evidence(&findings, &acq, "0.0.1", &out_dir).expect("write");
    assert!(paths.envelope_json.exists());
    assert!(paths.findings_ndjson.exists());
    assert!(paths.findings_db.exists());
    assert_eq!(paths.finding_count, 2);
    assert!(!paths.finding_set_hash.is_empty());

    // Re-running with the same inputs MUST produce byte-identical files.
    let out_dir2 = tmpdir.path().join("ev2");
    let paths2 = write_unsigned_evidence(&findings, &acq, "0.0.1", &out_dir2).expect("write 2");
    let envelope_a = std::fs::read(&paths.envelope_json).expect("read");
    let envelope_b = std::fs::read(&paths2.envelope_json).expect("read");
    let ndjson_a = std::fs::read(&paths.findings_ndjson).expect("read");
    let ndjson_b = std::fs::read(&paths2.findings_ndjson).expect("read");
    assert_eq!(envelope_a, envelope_b, "envelope.json must be byte-identical across runs");
    assert_eq!(ndjson_a, ndjson_b, "findings.ndjson must be byte-identical across runs");
    assert_eq!(paths.finding_set_hash, paths2.finding_set_hash);
}
