//! Square anchored-prefix FP suppressor integration test
//! (`detector-trufflehog-square-hex-base64-dex-fp`).
//!
//! The Square credential detector in trufflehog matches `sq0` followed
//! by 30-43 chars of base64-ish content. On a 4.8 MB DEX with thousands
//! of long base64-encoded resource identifiers (Facebook Audience
//! Network's `assets/audience_network.dex` is the motivating case),
//! substring hits are inevitable and meaningless. The detector-local
//! fix anchors the regex to Square's documented full-prefix shapes.
//!
//! Acceptance gates this test exercises:
//!   1. Game Cashouts' audit with the guard emits zero Square FPs on the
//!      motivating shapes (covered by `negative_substring.ndjson` +
//!      `mixed.ndjson`).
//!   2. A real-Square-key fixture (with the right prefix + length) DOES
//!      still flag (covered by `positive.ndjson` + Square-row in
//!      `mixed.ndjson`).
//!   3. Fixtures exist under `tests/fixtures/detector-square-fp/` with
//!      positive + negative cases (this file consumes them).

use droidsaw_common::{Finding, Layer, Severity};
use std::path::PathBuf;

fn fixture(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/detector-square-fp")
        .join(name);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|_| panic!("fixture readable: {}", path.display()))
}

fn bootstrap_v3_db() -> tempfile::NamedTempFile {
    // write_credentials_db expects a v3-shaped DB; bootstrap via the
    // documented write_findings_db entry point first.
    let tmp = tempfile::NamedTempFile::new().expect("tempfile");
    droidsaw::commands::write_findings_db(
        &[Finding::new("BOOTSTRAP", Layer::Apk, Severity::Low, "bootstrap")],
        tmp.path(),
    )
    .expect("bootstrap write");
    tmp
}

fn count_square_findings(db_path: &std::path::Path) -> i64 {
    let conn = rusqlite::Connection::open(db_path).expect("open audit db");
    conn.query_row(
        "SELECT COUNT(*) FROM findings WHERE source='trufflehog' \
         AND id_tag = 'CREDENTIAL_SQUARE'",
        [],
        |r| r.get::<_, i64>(0),
    )
    .expect("count Square findings")
}

fn count_findings_for(db_path: &std::path::Path, id_tag: &str) -> i64 {
    let conn = rusqlite::Connection::open(db_path).expect("open audit db");
    conn.query_row(
        "SELECT COUNT(*) FROM findings WHERE source='trufflehog' AND id_tag = ?1",
        rusqlite::params![id_tag],
        |r| r.get::<_, i64>(0),
    )
    .expect("count by id_tag")
}

#[test]
fn positive_square_keys_admitted() {
    // All four documented Square key shapes must survive ingestion.
    // Acceptance gate 2: real Square keys still flag.
    let tmp = bootstrap_v3_db();
    let ndjson = fixture("positive.ndjson");
    let n = droidsaw::commands::write_credentials_db(&ndjson, tmp.path())
        .expect("write_credentials_db");
    assert_eq!(n, 4, "all four positive Square shapes admitted");
    assert_eq!(count_square_findings(tmp.path()), 4);
}

#[test]
fn negative_substring_square_dropped() {
    // Acceptance gate 1: zero Square FPs on `sq0` substring shapes.
    let tmp = bootstrap_v3_db();
    let ndjson = fixture("negative_substring.ndjson");
    let n = droidsaw::commands::write_credentials_db(&ndjson, tmp.path())
        .expect("write_credentials_db");
    assert_eq!(n, 0, "all five substring-shaped FPs suppressed");
    assert_eq!(count_square_findings(tmp.path()), 0);
}

#[test]
fn mixed_input_filters_only_square_fps() {
    // The filter is detector-keyed: AWS / PrivateKey rows pass through
    // unchanged; only Square rows are subject to the anchored-prefix
    // check. One real Square key admitted; two Square FPs dropped.
    let tmp = bootstrap_v3_db();
    let ndjson = fixture("mixed.ndjson");
    let n = droidsaw::commands::write_credentials_db(&ndjson, tmp.path())
        .expect("write_credentials_db");
    // 1 real Square + 1 AWS + 1 PrivateKey = 3 admitted; 2 Square FPs dropped.
    assert_eq!(n, 3, "non-Square detectors pass through; Square FPs dropped");
    assert_eq!(count_square_findings(tmp.path()), 1);
    assert_eq!(count_findings_for(tmp.path(), "CREDENTIAL_AWS"), 1);
    assert_eq!(count_findings_for(tmp.path(), "CREDENTIAL_PRIVATEKEY"), 1);
}

#[test]
fn audience_network_substring_motivating_case() {
    // Direct simulation of the motivating case: Facebook Audience
    // Network's class metadata trips `sq0` substring matching but
    // contains no real Square keys. A class-metadata-shaped string
    // like `Lcom/facebook/.../sq0internalRegistrationToken` is a
    // documented FP that must be silently dropped.
    let tmp = bootstrap_v3_db();
    let ndjson = "\
{\"DetectorName\":\"Square\",\"Raw\":\"Lcom/facebook/audience/sq0internalRegistrationToken_abcXYZ\",\"Verified\":false}
{\"DetectorName\":\"Square\",\"Raw\":\"sq0_AbCdEfGhIjKlMnOpQrStUvWxYz_resource_identifier\",\"Verified\":false}
";
    let n = droidsaw::commands::write_credentials_db(ndjson, tmp.path())
        .expect("write_credentials_db");
    assert_eq!(n, 0);
    assert_eq!(count_square_findings(tmp.path()), 0);
}
