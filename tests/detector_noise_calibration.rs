//! End-to-end fixture-driven test for detector pattern-noise
//! calibration.
//!
//! Drives `write_credentials_db` against curated NDJSON fixtures and
//! asserts the calibration outcomes:
//!
//! - **Gate 2** — real-positive shapes (Pendo APP_KEY JWT, AWS AKIA,
//!   OpenAI sk-proj-) must continue surfacing at Critical.
//! - **Gate 3** — fixtures live under `tests/fixtures/detector-noise/`
//!   and pin the calibration ratchet.

use droidsaw::commands::{migrate_findings_schema_to_current, write_credentials_db};
use std::path::PathBuf;

/// Fresh in-memory audit DB at the current schema rev. Mirrors the test
/// harness in `db_v2_to_v3_migration.rs`.
fn fresh_db_path() -> PathBuf {
    let dir = tempfile::tempdir().expect("tempdir created");
    let path = dir.path().join("audit.sqlite");
    // Persist tempdir for the test duration; the path returned outlives
    // the dir handle. Use a leaked Box to keep it alive — the OS will
    // reclaim the file at process exit.
    let _leaked: &'static tempfile::TempDir = Box::leak(Box::new(dir));
    path
}

fn open_at_current_schema(path: &std::path::Path) -> rusqlite::Connection {
    // write_credentials_db creates findings schema lazily (CREATE TABLE
    // IF NOT EXISTS in the migrator helper called by callers); we apply
    // the migrator explicitly so the schema_meta tracking is current.
    {
        let mut conn = rusqlite::Connection::open(path).expect("open DB");
        // Force the table to exist so the migrator has something to
        // apply. The schema_meta table is created by the migrator.
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS findings (
                rowid          INTEGER PRIMARY KEY,
                severity       TEXT NOT NULL,
                layer          TEXT NOT NULL,
                id_tag         TEXT NOT NULL,
                gauge_class    TEXT NOT NULL DEFAULT 'Semantic',
                source         TEXT NOT NULL DEFAULT 'manifest',
                confidence     TEXT NOT NULL DEFAULT 'unverified',
                dismiss_reason TEXT,
                detail         TEXT NOT NULL,
                cwe            INTEGER,
                extra          TEXT
            );
            CREATE VIRTUAL TABLE IF NOT EXISTS findings_fts
                USING fts5(detail, id_tag, source, content=findings, content_rowid=rowid, tokenize='porter unicode61');
            CREATE TABLE IF NOT EXISTS schema_meta (
                schema_rev INTEGER PRIMARY KEY,
                applied_at TEXT NOT NULL
            );",
        )
        .expect("base schema created");
        migrate_findings_schema_to_current(&mut conn).expect("migrate to current");
    }
    rusqlite::Connection::open(path).expect("reopen for queries")
}

fn read_fixture(rel: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

fn count_by_severity(conn: &rusqlite::Connection, severity: &str) -> i64 {
    conn.query_row(
        "SELECT COUNT(*) FROM findings WHERE source='trufflehog' AND severity=?1",
        rusqlite::params![severity],
        |row| row.get(0),
    )
    .unwrap_or(-1)
}

fn count_by_detector(conn: &rusqlite::Connection, detector: &str) -> i64 {
    conn.query_row(
        "SELECT COUNT(*) FROM findings \
         WHERE source='trufflehog' AND json_extract(extra, '$.detector')=?1",
        rusqlite::params![detector],
        |row| row.get(0),
    )
    .unwrap_or(-1)
}

#[test]
fn low_severity_downgrade_fixture_applies_calibration() {
    let path = fresh_db_path();
    let _conn = open_at_current_schema(&path);
    let ndjson = read_fixture("tests/fixtures/detector-noise/low_severity_downgrade/input.ndjson");
    let count = write_credentials_db(&ndjson, &path).expect("ingest succeeds");

    // Fixture has 10 lines: 5 low-severity (Box/Honeycomb/Myfreshworks/
    // Shortcut/Splunk) + 2 real-positive (Pendo / AWS) + 2 OpenAI
    // (one anchored, one locale) + 1 verified-Box. Skip-shapes are
    // covered by the class_name_skip fixture; nothing skipped here.
    assert_eq!(count, 10, "all 10 lines emitted (none skipped)");

    let conn = rusqlite::Connection::open(&path).expect("reopen");

    // Gate 1 (acceptance): the 5 low-severity detectors emit at Low.
    // Verified=true Box bypasses calibration → Critical.
    let low = count_by_severity(&conn, "Low");
    let critical = count_by_severity(&conn, "Critical");

    // Expected:
    //   Low=6 (Box[unverified] + Honeycomb + Myfreshworks + Shortcut +
    //          Splunk + OpenAI sk-Latn-SK)
    //   Critical=4 (Pendo + AWS + OpenAI sk-proj-… + Box[verified])
    assert_eq!(low, 6, "5 low-noise detectors + 1 OpenAI-locale = 6 Low");
    assert_eq!(critical, 4, "Pendo + AWS + OpenAI(sk-proj-) + verified Box = 4 Critical");

    // Gate 2 (acceptance): real-positive shapes preserved at Critical.
    // Pendo + AWS + OpenAI sk-proj- + verified-Box must all be Critical.
    let pendo_critical: i64 = conn.query_row(
        "SELECT COUNT(*) FROM findings WHERE json_extract(extra, '$.detector')='Pendo' AND severity='Critical'",
        [], |row| row.get(0)).unwrap_or(-1);
    assert_eq!(pendo_critical, 1, "Pendo APP_KEY JWT preserved Critical");

    let aws_critical: i64 = conn.query_row(
        "SELECT COUNT(*) FROM findings WHERE json_extract(extra, '$.detector')='AWS' AND severity='Critical'",
        [], |row| row.get(0)).unwrap_or(-1);
    assert_eq!(aws_critical, 1, "AWS AKIA preserved Critical");

    let verified_box_critical: i64 = conn.query_row(
        "SELECT COUNT(*) FROM findings \
         WHERE json_extract(extra, '$.detector')='Box' \
           AND json_extract(extra, '$.verified')=1 \
           AND severity='Critical'",
        [], |row| row.get(0)).unwrap_or(-1);
    assert_eq!(verified_box_critical, 1, "verified=true bypasses calibration");

    // Each detector should appear once.
    assert_eq!(count_by_detector(&conn, "Box"), 2, "Box: 1 unverified + 1 verified");
    assert_eq!(count_by_detector(&conn, "Honeycomb"), 1);
    assert_eq!(count_by_detector(&conn, "Myfreshworks"), 1);
    assert_eq!(count_by_detector(&conn, "Shortcut"), 1);
    assert_eq!(count_by_detector(&conn, "Splunk Observability Token"), 1);
}

#[test]
fn class_name_skip_fixture_drops_box_splunk_class_names() {
    let path = fresh_db_path();
    let _conn = open_at_current_schema(&path);
    let ndjson = read_fixture("tests/fixtures/detector-noise/class_name_skip/input.ndjson");
    let count = write_credentials_db(&ndjson, &path).expect("ingest succeeds");

    // Fixture has 4 lines:
    //   1. Box + BatteryMonitorFactoryPeerCleaner → SKIP (class-name)
    //   2. Splunk Observability Token + SpoofingApprovalScreen → SKIP
    //   3. Box + base64-shaped real token → EMIT(Low)
    //   4. Honeycomb + HoneycombBitmapFactory → EMIT(Info, _FP_ANDROID_CLASS)
    //      (sibling honeycomb_fp Filter 3 intercepts the class-name shape
    //      ahead of the row-1a blanket downgrade and tags it explicitly.)
    assert_eq!(count, 2, "2 skipped + 2 emitted");

    let conn = rusqlite::Connection::open(&path).expect("reopen");

    // Class-name FPs absent.
    let box_class_name: i64 = conn.query_row(
        "SELECT COUNT(*) FROM findings \
         WHERE json_extract(extra, '$.raw') LIKE '%BatteryMonitorFactoryPeerCleaner%'",
        [], |row| row.get(0)).unwrap_or(-1);
    assert_eq!(box_class_name, 0, "Box class-name FP skipped");

    let splunk_class_name: i64 = conn.query_row(
        "SELECT COUNT(*) FROM findings \
         WHERE json_extract(extra, '$.raw') LIKE '%SpoofingApprovalScreen%'",
        [], |row| row.get(0)).unwrap_or(-1);
    assert_eq!(splunk_class_name, 0, "Splunk class-name FP skipped");

    // Real-shape Box token emitted at Low (row 1a blanket downgrade);
    // Honeycomb class-name now emitted at Info with `_FP_ANDROID_CLASS`
    // tag (sibling honeycomb_fp precision anchor supersedes row-1a).
    let low_count = count_by_severity(&conn, "Low");
    assert_eq!(low_count, 1, "Box base64 token at Low (Honeycomb class-name now Info via honeycomb_fp)");

    let info_honeycomb_fp: i64 = conn.query_row(
        "SELECT COUNT(*) FROM findings \
         WHERE id_tag = 'CREDENTIAL_HONEYCOMB_FP_ANDROID_CLASS' \
           AND severity = 'Info'",
        [], |row| row.get(0)).unwrap_or(-1);
    assert_eq!(
        info_honeycomb_fp, 1,
        "Honeycomb class-name routed through honeycomb_fp Filter 3 → Info with shape tag"
    );
}

#[test]
fn malformed_ndjson_lines_silently_skipped() {
    // Robustness: malformed JSON lines are skipped per the existing
    // shipping behavior (`Ok(v): Result<serde_json::Value, _>` else-let).
    // The calibration must not panic on those lines.
    let path = fresh_db_path();
    let _conn = open_at_current_schema(&path);
    let ndjson = "not json\n{\"DetectorName\":\"Box\",\"Raw\":\"realtoken\",\"Verified\":false}\nanother bad line\n";
    let count = write_credentials_db(ndjson, &path).expect("ingest succeeds");
    assert_eq!(count, 1, "1 valid line emitted; 2 malformed silently skipped");

    let conn = rusqlite::Connection::open(&path).expect("reopen");
    let low = count_by_severity(&conn, "Low");
    assert_eq!(low, 1, "Box at Low");
}

#[test]
fn empty_ndjson_yields_zero_emit_no_panic() {
    let path = fresh_db_path();
    let _conn = open_at_current_schema(&path);
    let count = write_credentials_db("", &path).expect("ingest succeeds");
    assert_eq!(count, 0);
}

#[test]
fn discord_entropy_fixture_anchors_real_tokens_downgrades_fps() {
    // Family 3 (`top-trufflehog-detector-noise-broad-fp` Discord
    // composed anchor). Fixture has 5 lines:
    //   1. Discord + real-shape token (4 classes + high entropy) → Critical
    //   2. Discord + 2-class minified-bundle FP → Low (variety gate)
    //   3. Discord + 3-class low-entropy patterned → Low (entropy gate)
    //   4. Discord + only 2 segments → Low (structural gate)
    //   5. Discord + verified=true + bogus raw → Critical (verified bypass)
    let path = fresh_db_path();
    let _conn = open_at_current_schema(&path);
    let ndjson = read_fixture("tests/fixtures/detector-noise/discord_entropy/input.ndjson");
    let count = write_credentials_db(&ndjson, &path).expect("ingest succeeds");
    assert_eq!(count, 5, "all 5 lines emitted (none skipped)");

    let conn = rusqlite::Connection::open(&path).expect("reopen");
    let low = count_by_severity(&conn, "Low");
    let critical = count_by_severity(&conn, "Critical");
    assert_eq!(low, 3, "L2 + L3 + L4 = 3 Low (FP shapes)");
    assert_eq!(critical, 2, "L1 (real-shape) + L5 (verified bypass) = 2 Critical");

    // Detector-specific count assertion: all 5 lines are Discord.
    assert_eq!(count_by_detector(&conn, "Discord"), 5);

    // L1 real-shape must surface as Critical (the load-bearing positive
    // assertion — composed anchor must NOT downgrade real tokens).
    let l1_critical: i64 = conn.query_row(
        "SELECT COUNT(*) FROM findings \
         WHERE json_extract(extra, '$.raw') LIKE 'MTAxOTQ4MzgxMjU3Njc0NDgyOA.Gxq3-T.%' \
           AND severity='Critical'",
        [], |row| row.get(0)).unwrap_or(-1);
    assert_eq!(l1_critical, 1, "real-shape Discord token preserved at Critical");

    // L5 verified-true bypass: any verified=true Discord raw goes Critical
    // regardless of the calibrate predicate.
    let l5_verified: i64 = conn.query_row(
        "SELECT COUNT(*) FROM findings \
         WHERE json_extract(extra, '$.detector')='Discord' \
           AND json_extract(extra, '$.verified')=1 \
           AND severity='Critical'",
        [], |row| row.get(0)).unwrap_or(-1);
    assert_eq!(l5_verified, 1, "verified=true Discord bypasses calibration");
}

#[test]
fn missing_detectorname_field_defaults_unknown_emits_critical() {
    // If `DetectorName` is absent the existing `unwrap_or("unknown")`
    // path applies; "unknown" is not in the low-severity list → Critical.
    let path = fresh_db_path();
    let _conn = open_at_current_schema(&path);
    let ndjson = "{\"Raw\":\"abc\",\"Verified\":false}\n";
    let count = write_credentials_db(ndjson, &path).expect("ingest succeeds");
    assert_eq!(count, 1);

    let conn = rusqlite::Connection::open(&path).expect("reopen");
    let critical = count_by_severity(&conn, "Critical");
    assert_eq!(critical, 1, "unknown detector → Critical (preserves shipping behavior)");
}
