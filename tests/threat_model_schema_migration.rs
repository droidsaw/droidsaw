//! v1 → v2 schema migration test for the threat-model foundations.
//!
//! Acceptance gate: a sqlite DB created on the v1 schema must be
//! readable after the v2 migration runs. The migration is strictly
//! additive — every existing v1 column / row remains intact and
//! accessible at the same column index.
//!
//! Test plan:
//!   1. Open an in-memory DB and apply `v1_schema.sql`.
//!   2. INSERT a v1-shaped findings row.
//!   3. Run `migrate_findings_schema_to_current` (the v2 migration).
//!   4. Read the row back and assert v1 columns are intact.
//!   5. Read the new v2 columns from the same row; they must equal the
//!      DEFAULTs the migration installed.
//!   6. Confirm the new tables (`third_parties`, `acquisition_metadata`,
//!      `declared_claims`) exist and are queryable.
//!   7. Confirm `schema_meta.schema_rev` is `FINDINGS_SCHEMA_REV`.
//!   8. Re-running the migration is a no-op.

use std::path::PathBuf;

use droidsaw::commands::{migrate_findings_schema_to_current, FINDINGS_SCHEMA_REV};

fn v1_schema_sql() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/threat-model/schema-migrations/v1_schema.sql");
    std::fs::read_to_string(&path).expect("v1 schema fixture readable")
}

fn open_v1_db() -> rusqlite::Connection {
    let conn = rusqlite::Connection::open_in_memory().expect("in-memory DB");
    conn.execute_batch(&v1_schema_sql()).expect("apply v1 schema");
    conn
}

fn insert_v1_findings_row(conn: &rusqlite::Connection) {
    conn.execute(
        "INSERT INTO findings (severity, layer, id_tag, detail, cwe, extra) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        rusqlite::params!["High", "Apk", "TM_TEST_TAG", "v1 detail row", 200, r#"{"k":"v"}"#],
    )
    .expect("v1 insert succeeds");
}

#[test]
fn v1_to_v2_migration_preserves_existing_row_and_adds_new_columns() {
    let mut conn = open_v1_db();
    insert_v1_findings_row(&conn);

    migrate_findings_schema_to_current(&mut conn).expect("v2 migration succeeds");

    // V1 columns intact.
    let (severity, layer, id_tag, detail, cwe, extra): (String, String, String, String, i64, String) =
        conn.query_row(
            "SELECT severity, layer, id_tag, detail, cwe, extra FROM findings WHERE id_tag = ?1",
            rusqlite::params!["TM_TEST_TAG"],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?)),
        )
        .expect("read v1 columns back");
    assert_eq!(severity, "High");
    assert_eq!(layer, "Apk");
    assert_eq!(id_tag, "TM_TEST_TAG");
    assert_eq!(detail, "v1 detail row");
    assert_eq!(cwe, 200);
    assert_eq!(extra, r#"{"k":"v"}"#);

    // V2 columns return their DEFAULTs on the migrated row.
    let (
        adversary_profile_relevance,
        completeness,
        source_api,
        source_api_args,
        resolution,
    ): (String, String, Option<String>, Option<String>, Option<String>) = conn
        .query_row(
            "SELECT adversary_profile_relevance, completeness, source_api, source_api_args, resolution \
             FROM findings WHERE id_tag = ?1",
            rusqlite::params!["TM_TEST_TAG"],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
        )
        .expect("read v2 columns back");
    assert_eq!(adversary_profile_relevance, "[]");
    assert_eq!(completeness, "present");
    assert!(source_api.is_none(), "source_api is nullable");
    assert!(source_api_args.is_none(), "source_api_args is nullable");
    assert!(resolution.is_none(), "resolution is nullable");
}

#[test]
fn v2_migration_creates_three_new_tables() {
    let mut conn = open_v1_db();
    migrate_findings_schema_to_current(&mut conn).expect("v2 migration succeeds");

    for table in ["third_parties", "acquisition_metadata", "declared_claims"] {
        let n: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                rusqlite::params![table],
                |r| r.get(0),
            )
            .expect("sqlite_master query");
        assert_eq!(n, 1, "expected one table named {table}");
    }
}

#[test]
fn v2_migration_records_schema_rev() {
    let mut conn = open_v1_db();
    migrate_findings_schema_to_current(&mut conn).expect("v2 migration succeeds");

    let rev: i64 = conn
        .query_row("SELECT MAX(schema_rev) FROM schema_meta", [], |r| r.get(0))
        .expect("schema_meta queryable");
    assert_eq!(rev, FINDINGS_SCHEMA_REV);
}

#[test]
fn v2_migration_is_idempotent() {
    let mut conn = open_v1_db();
    insert_v1_findings_row(&conn);

    // First pass.
    migrate_findings_schema_to_current(&mut conn).expect("first pass");
    let n_meta_after_first: i64 = conn
        .query_row("SELECT COUNT(*) FROM schema_meta", [], |r| r.get(0))
        .expect("count");
    let n_third_parties_after_first: i64 = conn
        .query_row("SELECT COUNT(*) FROM third_parties", [], |r| r.get(0))
        .expect("count");
    assert_eq!(n_meta_after_first, 1);
    assert_eq!(n_third_parties_after_first, 0);

    // Second pass MUST be a no-op (no extra schema_meta row, no errors).
    migrate_findings_schema_to_current(&mut conn).expect("second pass no-op");
    let n_meta_after_second: i64 = conn
        .query_row("SELECT COUNT(*) FROM schema_meta", [], |r| r.get(0))
        .expect("count");
    assert_eq!(
        n_meta_after_second, 1,
        "second migration pass must not add another schema_meta row"
    );

    // V1 row still readable.
    let id_tag: String = conn
        .query_row(
            "SELECT id_tag FROM findings WHERE id_tag = ?1",
            rusqlite::params!["TM_TEST_TAG"],
            |row| row.get(0),
        )
        .expect("v1 row still present");
    assert_eq!(id_tag, "TM_TEST_TAG");
}

#[test]
fn write_findings_db_runs_migration_on_fresh_db() {
    // The integration path: `write_findings_db` should produce a DB at v2
    // even on a fresh DB path that doesn't pre-exist on disk.
    use droidsaw_common::{Finding, Layer, Severity};

    let tmp = tempfile::NamedTempFile::new().expect("tempfile");
    let f = Finding::new("TM_TEST_FRESH", Layer::Apk, Severity::High, "fresh-DB integration");

    droidsaw::commands::write_findings_db(&[f], tmp.path()).expect("write_findings_db");

    let conn = rusqlite::Connection::open(tmp.path()).expect("open back");
    let rev: i64 = conn
        .query_row("SELECT MAX(schema_rev) FROM schema_meta", [], |r| r.get(0))
        .expect("schema_meta exists on fresh DB");
    assert_eq!(rev, FINDINGS_SCHEMA_REV);

    // Read the row back; its v2 columns should be at default.
    let (id_tag, completeness): (String, String) = conn
        .query_row(
            "SELECT id_tag, completeness FROM findings WHERE id_tag = ?1",
            rusqlite::params!["TM_TEST_FRESH"],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("row readable");
    assert_eq!(id_tag, "TM_TEST_FRESH");
    assert_eq!(completeness, "present");
}
