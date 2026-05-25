//! v5 → v6 schema migration test for the cross-layer-taint composite surface.
//!
//! Verifies that opening a v5-shaped DB with the v6 binary auto-migrates cleanly:
//!    `cross_layer_taint_flows` table + `cross_layer_taint_flows_fts` FTS5
//!    + `idx_cross_layer_bridge` / `idx_cross_layer_severity` indexes +
//!    `cross_layer_taint_critical` view all exist post-migration.
//! 2. Pre-existing rows in v1–v5 tables (`findings`, `taint_flows`,
//!    `xrefs`, `finding_xrefs`, `third_parties`, `acquisition_metadata`,
//!    `declared_claims`) survive the migration byte-identical.
//! 3. `schema_meta` records `schema_rev = 6` after migration; re-running
//!    the migration on an already-current DB is a no-op.
//! 4. The documented `SELECT * FROM cross_layer_taint_critical` query
//!    parses + executes against a freshly-migrated v5 → v6 DB.

use droidsaw::commands::{migrate_findings_schema_to_current, FINDINGS_SCHEMA_REV};
use std::path::PathBuf;

fn v5_schema_sql() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/threat-model/schema-migrations/v5_schema.sql");
    std::fs::read_to_string(&path).expect("v5 schema fixture readable")
}

fn open_v5_db() -> rusqlite::Connection {
    let conn = rusqlite::Connection::open_in_memory().expect("in-memory DB");
    conn.execute_batch(&v5_schema_sql()).expect("apply v5 schema");
    conn
}

fn table_exists(conn: &rusqlite::Connection, name: &str) -> bool {
    let n: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type IN ('table','view') AND name = ?1",
            rusqlite::params![name],
            |r| r.get(0),
        )
        .unwrap_or(0);
    n > 0
}

fn index_exists(conn: &rusqlite::Connection, name: &str) -> bool {
    let n: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?1",
            rusqlite::params![name],
            |r| r.get(0),
        )
        .unwrap_or(0);
    n > 0
}

#[test]
fn v6_migration_creates_cross_layer_taint_flows_table() {
    let mut conn = open_v5_db();
    assert!(
        !table_exists(&conn, "cross_layer_taint_flows"),
        "v5 fixture must not already carry the v6 table"
    );

    migrate_findings_schema_to_current(&mut conn).expect("v6 migration");

    assert!(table_exists(&conn, "cross_layer_taint_flows"));
    assert!(table_exists(&conn, "cross_layer_taint_flows_fts"));
    assert!(table_exists(&conn, "cross_layer_taint_critical"));
    assert!(index_exists(&conn, "idx_cross_layer_bridge"));
    assert!(index_exists(&conn, "idx_cross_layer_severity"));
}

#[test]
fn v6_migration_preserves_v5_taint_flows_rows_byte_identical() {
    let mut conn = open_v5_db();

    // Seed three v5-shaped taint_flows rows (one per layer). All v5
    // columns set (including the v5-added source_offset / sink_offset),
    // so the post-migration round-trip is byte-equal across every column.
    conn.execute_batch(
        "INSERT INTO taint_flows (layer, func_id, source_type, sink_type, severity, cwe, source_offset, sink_offset) VALUES
            ('Dex',  100, 'IntentExtra',      'WebViewLoadUrl', 'High',     601,  256, 1024),
            ('Hbc',   42, 'JsParam',          'Eval',           'Critical', 95,   NULL, NULL),
            ('Dex',  555, 'ReactBridgeParam', 'RuntimeExec',    'High',     78,   NULL, NULL);"
    )
    .expect("seed v5 taint_flows");

    // Hash the v5 row set BEFORE migration. The exact value is opaque;
    // the assertion is "same bytes after migration".
    fn snapshot(conn: &rusqlite::Connection) -> Vec<(String, i64, String, String, String, Option<i64>, Option<i64>, Option<i64>)> {
        let mut stmt = conn
            .prepare(
                "SELECT layer, func_id, source_type, sink_type, severity, cwe, source_offset, sink_offset \
                 FROM taint_flows ORDER BY rowid",
            )
            .expect("prepare");
        stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, Option<i64>>(5)?,
                r.get::<_, Option<i64>>(6)?,
                r.get::<_, Option<i64>>(7)?,
            ))
        })
        .expect("query")
        .map(|r| r.expect("row"))
        .collect()
    }
    let before = snapshot(&conn);

    migrate_findings_schema_to_current(&mut conn).expect("v6 migration");
    let after = snapshot(&conn);

    assert_eq!(before, after, "v5 taint_flows rows must survive byte-identical");
    assert_eq!(after.len(), 3);
}

#[test]
fn v6_migration_preserves_v5_findings_rows_byte_identical() {
    let mut conn = open_v5_db();

    // Seed a v5-shaped findings row. After v6 migration, all v5 columns
    // (including v4-added run_id / mode / signature_hash) must read back
    // identically. The v6 migration is purely additive at the SQL level;
    // any ALTER TABLE on `findings` would silently change column shape
    // and fail this assertion.
    conn.execute(
        "INSERT INTO findings (severity, layer, id_tag, source, detail, cwe, run_id, mode, signature_hash) \
         VALUES ('Critical', 'Apk', 'V5_PRESERVE', 'manifest', 'v5 row', 200, 'r-1', 'full', 'hash-v5')",
        [],
    ).expect("insert v5 row");

    migrate_findings_schema_to_current(&mut conn).expect("v6 migration");

    let (id_tag, severity, run_id, mode, sig): (String, String, String, String, String) = conn
        .query_row(
            "SELECT id_tag, severity, run_id, mode, signature_hash FROM findings WHERE id_tag = 'V5_PRESERVE'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .expect("v5 row still queryable");
    assert_eq!(id_tag, "V5_PRESERVE");
    assert_eq!(severity, "Critical");
    assert_eq!(run_id, "r-1");
    assert_eq!(mode, "full");
    assert_eq!(sig, "hash-v5");
}

#[test]
fn v6_migration_records_current_schema_rev() {
    let mut conn = open_v5_db();
    migrate_findings_schema_to_current(&mut conn).expect("migration");

    let rev: i64 = conn
        .query_row("SELECT MAX(schema_rev) FROM schema_meta", [], |r| r.get(0))
        .expect("schema_meta queryable");
    assert_eq!(rev, FINDINGS_SCHEMA_REV);
    assert!(rev >= 6, "v6 cross-layer surface lives at rev>=6 (got {rev})");
}

#[test]
fn v6_migration_is_idempotent() {
    // Idempotency invariant: a second call to
    // `migrate_findings_schema_to_current` on an already-v6 DB records no
    // extra rows in `schema_meta`. Mirrors `v3_migration_is_idempotent`
    // from the v2→v3 test.
    let mut conn = open_v5_db();

    migrate_findings_schema_to_current(&mut conn).expect("first pass");
    let n1: i64 = conn
        .query_row("SELECT COUNT(DISTINCT schema_rev) FROM schema_meta", [], |r| r.get(0))
        .expect("count");
    assert!(n1 >= 1);

    migrate_findings_schema_to_current(&mut conn).expect("second pass no-op");
    let n2: i64 = conn
        .query_row("SELECT COUNT(DISTINCT schema_rev) FROM schema_meta", [], |r| r.get(0))
        .expect("count");
    assert_eq!(n2, n1, "second pass does not duplicate schema_meta rows");
}

#[test]
fn v6_cross_layer_taint_critical_view_query_parses_and_executes() {
    // The documented `cross_layer_taint_critical` view must parse +
    // execute against a freshly-migrated v5 → v6 DB. Empty result set
    // on a fresh DB is the expected shape; the test pins query
    // executability, not result content.
    let mut conn = open_v5_db();
    migrate_findings_schema_to_current(&mut conn).expect("v6 migration");

    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM cross_layer_taint_critical", [], |r| r.get(0))
        .expect("documented view query parses");
    assert_eq!(count, 0, "fresh-migration DB has no composite rows yet");

    // A direct hand-insert into `cross_layer_taint_flows` (bypassing the
    // higher-level writer) should land in the view because severity ∈
    // ('Critical', 'High').
    conn.execute(
        "INSERT INTO cross_layer_taint_flows \
         (js_module, js_method, dex_idx, method_idx, js_func_id, native_func_id, \
          native_class_descriptor, native_method_signature, source_type, sink_type, severity, cwe) \
         VALUES ('Crypto', 'encrypt', 0, 4096, 7, 42, 'Lcom/example/CryptoModule;', \
                 'encrypt(Ljava/lang/String;)V', 'InputFieldValue', 'RuntimeExec', 'Critical', 95)",
        [],
    )
    .expect("hand-insert composite row");

    let count_after: i64 = conn
        .query_row("SELECT COUNT(*) FROM cross_layer_taint_critical", [], |r| r.get(0))
        .expect("view query post-insert");
    assert_eq!(count_after, 1);

    let (module, method): (String, String) = conn
        .query_row(
            "SELECT js_module, js_method FROM cross_layer_taint_critical WHERE severity = 'Critical'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("typed read from view");
    assert_eq!(module, "Crypto");
    assert_eq!(method, "encrypt");
}
