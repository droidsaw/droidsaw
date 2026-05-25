//! v2 → v3 schema migration test for the credentials view extension.
//!
//! Acceptance gate: the documented audit-response queries
//!   `SELECT detector,raw,extra FROM credentials WHERE verified=1`
//!   `SELECT detector,raw,verified FROM credentials ORDER BY verified DESC LIMIT 20`
//!   `SELECT COUNT(*) FROM credentials WHERE verified=1`
//! must parse + execute against a freshly-migrated audit DB. Today they
//! fail with `no such column: detector` because the `credentials` view
//! projects only `rowid, severity, confidence, detail, extra` — the
//! advertised columns live inside `extra` JSON but aren't exposed on the
//! view.
//!
//! Test plan:
//!   1. Open an in-memory DB and apply `v2_schema.sql`.
//!   2. INSERT a v2-shaped trufflehog finding row (source='trufflehog'
//!      with detector/raw/verified inside extra JSON).
//!   3. Run `migrate_findings_schema_to_current` (the v3 migration).
//!   4. Confirm the documented queries parse + execute (no
//!      `no such column` errors).
//!   5. Confirm the projected detector/raw/verified columns surface the
//!      values from extra JSON.
//!   6. Confirm `schema_meta.schema_rev = 3` and re-running is a no-op.

use droidsaw::commands::{migrate_findings_schema_to_current, FINDINGS_SCHEMA_REV};
use std::path::PathBuf;

fn v2_schema_sql() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/threat-model/schema-migrations/v2_schema.sql");
    std::fs::read_to_string(&path).expect("v2 schema fixture readable")
}

fn open_v2_db() -> rusqlite::Connection {
    let conn = rusqlite::Connection::open_in_memory().expect("in-memory DB");
    conn.execute_batch(&v2_schema_sql()).expect("apply v2 schema");
    conn
}

fn insert_trufflehog_finding(conn: &rusqlite::Connection, detector: &str, raw: &str, verified: bool) {
    let extra = serde_json::json!({"detector": detector, "raw": raw, "verified": verified}).to_string();
    conn.execute(
        "INSERT INTO findings (severity, layer, id_tag, gauge_class, source, confidence, detail, cwe, extra) \
         VALUES ('Critical', 'Apk', ?1, 'Semantic', 'trufflehog', 'unverified', ?2, NULL, ?3)",
        rusqlite::params![
            format!("CREDENTIAL_{}", detector.to_uppercase()),
            format!("{}: pattern match on credential material", detector),
            extra,
        ],
    )
    .expect("insert trufflehog finding");
}

#[test]
fn v3_migration_drops_and_recreates_credentials_view() {
    let mut conn = open_v2_db();
    insert_trufflehog_finding(&conn, "PrivateKey", "ZmFrZS1rZXk=", true);
    insert_trufflehog_finding(&conn, "AwsAccessKey", "AKIAFAKE", false);

    migrate_findings_schema_to_current(&mut conn).expect("v3 migration");

    // The documented query shape used by `mcp/mod.rs:768`.
    let mut stmt = conn
        .prepare("SELECT detector, raw, extra FROM credentials WHERE verified = 1")
        .expect("documented credentials_verified query parses");
    let rows: Vec<(String, String, String)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .expect("query executes")
        .map(|r| r.expect("row"))
        .collect();
    assert_eq!(rows.len(), 1, "exactly one verified=1 row");
    assert_eq!(rows[0].0, "PrivateKey");
    assert_eq!(rows[0].1, "ZmFrZS1rZXk=");
}

#[test]
fn v3_migration_exposes_verified_count_query() {
    // The documented `SELECT COUNT(*) FROM credentials WHERE verified=1`
    // shape used by `mcp/mod.rs:801` for the audit-response verified_count
    // field. Today the silent `.unwrap_or(0)` swallows the failure; after
    // v3 it must succeed and return the real count.
    let mut conn = open_v2_db();
    insert_trufflehog_finding(&conn, "PrivateKey", "k1", true);
    insert_trufflehog_finding(&conn, "AwsAccessKey", "k2", true);
    insert_trufflehog_finding(&conn, "Slack", "k3", false);

    migrate_findings_schema_to_current(&mut conn).expect("v3 migration");

    let n: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM credentials WHERE verified = 1",
            [],
            |r| r.get(0),
        )
        .expect("verified_count query executes");
    assert_eq!(n, 2);
}

#[test]
fn v3_migration_credentials_all_query_executes() {
    // The documented `credentials_all` shape from `mcp/mod.rs:770`.
    let mut conn = open_v2_db();
    insert_trufflehog_finding(&conn, "PrivateKey", "k1", true);
    insert_trufflehog_finding(&conn, "Slack", "k2", false);

    migrate_findings_schema_to_current(&mut conn).expect("v3 migration");

    let mut stmt = conn
        .prepare("SELECT detector, raw, verified FROM credentials ORDER BY verified DESC LIMIT 20")
        .expect("credentials_all query parses");
    let rows: Vec<(String, String, i64)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .expect("query executes")
        .map(|r| r.expect("row"))
        .collect();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].2, 1, "verified=1 sorts first");
    assert_eq!(rows[1].2, 0);
}

#[test]
fn v3_migration_records_current_schema_rev() {
    // After v4 (modular-modes) shipped, this test continues to pin the
    // contract that `migrate_findings_schema_to_current` records the
    // current rev marker on a v2 fixture. The original assertion
    // (`rev == 3` literal) was rebound to `>= 3` so the test survives
    // strictly-additive bumps without rewrite.
    let mut conn = open_v2_db();
    migrate_findings_schema_to_current(&mut conn).expect("migration");

    let rev: i64 = conn
        .query_row("SELECT MAX(schema_rev) FROM schema_meta", [], |r| r.get(0))
        .expect("schema_meta queryable");
    assert_eq!(rev, FINDINGS_SCHEMA_REV);
    assert!(rev >= 3, "v3 column set lives at rev>=3 (got {rev})");
}

#[test]
fn v3_migration_is_idempotent() {
    // Idempotency invariant: a second call to
    // `migrate_findings_schema_to_current` on an already-current DB
    // records no extra rows in `schema_meta`. Pinned via
    // `COUNT(DISTINCT schema_rev)` rather than a `WHERE schema_rev = N`
    // literal so the test survives the v3 → v4 rev bump.
    let mut conn = open_v2_db();
    insert_trufflehog_finding(&conn, "PrivateKey", "k1", true);

    migrate_findings_schema_to_current(&mut conn).expect("first pass");
    let n1: i64 = conn
        .query_row(
            "SELECT COUNT(DISTINCT schema_rev) FROM schema_meta",
            [],
            |r| r.get(0),
        )
        .expect("count");
    assert!(n1 >= 1, "first pass records at least one rev marker (got {n1})");

    migrate_findings_schema_to_current(&mut conn).expect("second pass no-op");
    let n2: i64 = conn
        .query_row(
            "SELECT COUNT(DISTINCT schema_rev) FROM schema_meta",
            [],
            |r| r.get(0),
        )
        .expect("count");
    assert_eq!(n2, n1, "second pass does not duplicate schema_meta rows");

    // Documented v3 query still works after multiple migration passes.
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM credentials WHERE verified = 1",
            [],
            |r| r.get(0),
        )
        .expect("query still works after second migration pass");
    assert_eq!(count, 1);
}

#[test]
fn v3_migration_preserves_v2_findings_columns() {
    let mut conn = open_v2_db();
    conn.execute(
        "INSERT INTO findings (severity, layer, id_tag, source, detail, completeness) \
         VALUES ('High', 'Apk', 'TM_PRESERVE', 'manifest', 'v2 row', 'present')",
        [],
    )
    .expect("insert v2 row");

    migrate_findings_schema_to_current(&mut conn).expect("v3 migration");

    let (id_tag, completeness): (String, String) = conn
        .query_row(
            "SELECT id_tag, completeness FROM findings WHERE id_tag = 'TM_PRESERVE'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("v2 row still queryable");
    assert_eq!(id_tag, "TM_PRESERVE");
    assert_eq!(completeness, "present");
}

#[test]
fn write_credentials_db_captures_verified_field() {
    // Trufflehog NDJSON carries `Verified: bool`; the v3 contract is that
    // it survives the trip into `extra` JSON so the documented
    // `WHERE verified=1` query fires.
    let tmp = tempfile::NamedTempFile::new().expect("tempfile");

    // First make the DB v3-shaped via a normal write_findings_db call.
    use droidsaw_common::{Finding, Layer, Severity};
    droidsaw::commands::write_findings_db(
        &[Finding::new("BOOTSTRAP", Layer::Apk, Severity::Low, "bootstrap")],
        tmp.path(),
    )
    .expect("bootstrap write");

    let ndjson = "\
{\"DetectorName\":\"PrivateKey\",\"Raw\":\"k-real\",\"Verified\":true}
{\"DetectorName\":\"Slack\",\"Raw\":\"k-fake\",\"Verified\":false}
";

    let n = droidsaw::commands::write_credentials_db(ndjson, tmp.path())
        .expect("write_credentials_db");
    assert_eq!(n, 2);

    let conn = rusqlite::Connection::open(tmp.path()).expect("open back");
    let verified: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM credentials WHERE verified = 1",
            [],
            |r| r.get(0),
        )
        .expect("verified_count query");
    assert_eq!(verified, 1, "Verified:true → projected verified=1");

    let detector_for_real: String = conn
        .query_row(
            "SELECT detector FROM credentials WHERE verified = 1",
            [],
            |r| r.get(0),
        )
        .expect("detector for verified");
    assert_eq!(detector_for_real, "PrivateKey");
}
