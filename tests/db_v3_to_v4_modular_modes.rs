//! v3 → v4 schema migration + modular-modes incremental DB tests.
//!
//! Acceptance gates:
//! - DB schema v3 → v4 additive migration: `findings` table gains
//!   `run_id`, `mode`, `signature_hash`. v3-schema fixture loads cleanly.
//! - Re-running same mode UPSERTS by stable finding identity.
//! - Re-running a different mode ADDS new findings; prior-mode findings
//!   remain.
//! - `update_db=false` (one-shot mode) clears prior detector rows before
//!   inserting fresh ones.

use droidsaw::commands::{
    finding_signature_hash, migrate_findings_schema_to_current,
    write_findings_db, write_findings_db_with_run, FINDINGS_SCHEMA_REV,
};
use droidsaw_common::{Finding, Layer, Severity};
use std::path::PathBuf;

fn v2_schema_sql() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/threat-model/schema-migrations/v2_schema.sql");
    std::fs::read_to_string(&path).expect("v2 schema fixture readable")
}

fn open_v2_db_in_memory() -> rusqlite::Connection {
    let conn = rusqlite::Connection::open_in_memory().expect("in-memory DB");
    conn.execute_batch(&v2_schema_sql()).expect("apply v2 schema");
    conn
}

#[test]
fn v4_migration_records_current_schema_rev() {
    let mut conn = open_v2_db_in_memory();
    migrate_findings_schema_to_current(&mut conn).expect("v2 → v4 migration");

    let rev: i64 = conn
        .query_row("SELECT MAX(schema_rev) FROM schema_meta", [], |r| r.get(0))
        .expect("schema_meta queryable");
    assert_eq!(rev, FINDINGS_SCHEMA_REV);
    assert!(rev >= 4, "v4 column set should be live (rev={rev})");
}

#[test]
fn v4_migration_adds_modular_mode_columns() {
    let mut conn = open_v2_db_in_memory();
    migrate_findings_schema_to_current(&mut conn).expect("v4 migration");

    let mut stmt = conn
        .prepare("PRAGMA table_info(findings)")
        .expect("table_info queryable");
    let mut rows = stmt.query([]).expect("query");
    let mut cols: Vec<String> = Vec::new();
    while let Some(row) = rows.next().expect("row") {
        let name: String = row.get(1).expect("column name");
        cols.push(name);
    }
    for required in ["run_id", "mode", "signature_hash"] {
        assert!(
            cols.iter().any(|c| c == required),
            "v4 must add {required} column (got {cols:?})",
        );
    }
}

#[test]
fn v4_migration_creates_unique_index_on_signature_hash() {
    let mut conn = open_v2_db_in_memory();
    migrate_findings_schema_to_current(&mut conn).expect("v4 migration");

    let exists: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master \
             WHERE type='index' AND name='findings_signature_hash_uniq'",
            [],
            |r| r.get(0),
        )
        .expect("sqlite_master queryable");
    assert_eq!(exists, 1, "UNIQUE index on signature_hash present");
}

#[test]
fn v4_migration_is_idempotent_under_repeated_calls() {
    let mut conn = open_v2_db_in_memory();
    migrate_findings_schema_to_current(&mut conn).expect("first pass");
    let revs1: i64 = conn
        .query_row("SELECT COUNT(DISTINCT schema_rev) FROM schema_meta", [], |r| r.get(0))
        .expect("count");
    migrate_findings_schema_to_current(&mut conn).expect("second pass no-op");
    let revs2: i64 = conn
        .query_row("SELECT COUNT(DISTINCT schema_rev) FROM schema_meta", [], |r| r.get(0))
        .expect("count");
    assert_eq!(revs1, revs2, "second migration call records no new revs");
}

#[test]
fn finding_signature_hash_is_deterministic() {
    let f = Finding::new("BASIC_TAG", Layer::Apk, Severity::High, "detail string");
    let h1 = finding_signature_hash(&f);
    let h2 = finding_signature_hash(&f);
    assert_eq!(h1, h2, "same finding twice produces same hash");
    assert_eq!(h1.len(), 64, "sha256 hex is 64 chars");
}

#[test]
fn finding_signature_hash_distinguishes_id_tag_layer_source_detail() {
    use droidsaw_common::finding::Source;
    let base = Finding::new("X", Layer::Apk, Severity::High, "d").with_source(Source::Manifest);
    let differ_id = Finding::new("Y", Layer::Apk, Severity::High, "d").with_source(Source::Manifest);
    let differ_layer = Finding::new("X", Layer::Dex, Severity::High, "d").with_source(Source::Manifest);
    let differ_detail = Finding::new("X", Layer::Apk, Severity::High, "different").with_source(Source::Manifest);
    let differ_source = Finding::new("X", Layer::Apk, Severity::High, "d").with_source(Source::Yara);

    let h_base = finding_signature_hash(&base);
    assert_ne!(h_base, finding_signature_hash(&differ_id));
    assert_ne!(h_base, finding_signature_hash(&differ_layer));
    assert_ne!(h_base, finding_signature_hash(&differ_detail));
    assert_ne!(h_base, finding_signature_hash(&differ_source));
}

#[test]
fn finding_signature_hash_ignores_severity() {
    // Severity downgrades / re-classifications should still upsert as
    // the same finding: severity is not part of identity.
    let f1 = Finding::new("RE_CLASSIFIED", Layer::Apk, Severity::High, "same detail");
    let f2 = Finding::new("RE_CLASSIFIED", Layer::Apk, Severity::Medium, "same detail");
    assert_eq!(
        finding_signature_hash(&f1),
        finding_signature_hash(&f2),
        "severity reclassification preserves stable identity",
    );
}

#[test]
fn write_findings_db_with_run_records_run_id_and_mode() {
    let tmp = tempfile::NamedTempFile::new().expect("tempfile");
    let f = Finding::new("BASIC_FIND", Layer::Apk, Severity::High, "detail");
    write_findings_db_with_run(
        &[f],
        tmp.path(),
        Some("run-test"),
        Some("basic"),
        true,
    )
    .expect("write");

    let conn = rusqlite::Connection::open(tmp.path()).expect("open");
    let (run_id, mode_col, sig): (String, String, String) = conn
        .query_row(
            "SELECT run_id, mode, signature_hash FROM findings WHERE id_tag = 'BASIC_FIND'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .expect("row");
    assert_eq!(run_id, "run-test");
    assert_eq!(mode_col, "basic");
    assert_eq!(sig.len(), 64);
}

#[test]
fn rerun_same_mode_upserts_no_duplicates() {
    let tmp = tempfile::NamedTempFile::new().expect("tempfile");
    let f = Finding::new("DUP_FIND", Layer::Apk, Severity::High, "same detail");

    let n1 = write_findings_db_with_run(
        std::slice::from_ref(&f),
        tmp.path(),
        Some("run-1"),
        Some("basic"),
        true,
    )
    .expect("first run");
    assert_eq!(n1, 1, "first run inserts one row");

    let n2 = write_findings_db_with_run(
        std::slice::from_ref(&f),
        tmp.path(),
        Some("run-2"),
        Some("basic"),
        true,
    )
    .expect("second run");
    assert_eq!(n2, 0, "INSERT OR IGNORE returns 0 on duplicate signature_hash");

    let conn = rusqlite::Connection::open(tmp.path()).expect("open");
    let total: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM findings WHERE id_tag = 'DUP_FIND'",
            [],
            |r| r.get(0),
        )
        .expect("count");
    assert_eq!(total, 1, "no duplicate row after re-run");
}

#[test]
fn rerun_different_mode_adds_new_findings_without_clobbering_prior() {
    let tmp = tempfile::NamedTempFile::new().expect("tempfile");
    use droidsaw_common::finding::Source;

    let basic_finding = Finding::new(
        "BASIC_FIND", Layer::Apk, Severity::High, "basic detail",
    )
    .with_source(Source::Manifest);
    let semgrep_finding = Finding::new(
        "SEMGREP_FIND", Layer::Dex, Severity::Medium, "semgrep detail",
    )
    .with_source(Source::Semgrep);

    write_findings_db_with_run(
        std::slice::from_ref(&basic_finding),
        tmp.path(),
        Some("run-basic"),
        Some("basic"),
        true,
    )
    .expect("basic");
    write_findings_db_with_run(
        std::slice::from_ref(&semgrep_finding),
        tmp.path(),
        Some("run-semgrep"),
        Some("semgrep"),
        true,
    )
    .expect("semgrep");

    let conn = rusqlite::Connection::open(tmp.path()).expect("open");
    let total: i64 = conn
        .query_row("SELECT COUNT(*) FROM findings", [], |r| r.get(0))
        .expect("count");
    assert_eq!(total, 2, "both modes' findings persist");

    let modes: Vec<String> = {
        let mut stmt = conn
            .prepare("SELECT DISTINCT mode FROM findings ORDER BY mode")
            .expect("prep");
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .expect("query");
        rows.map(|r| r.expect("row")).collect()
    };
    assert_eq!(modes, vec!["basic".to_string(), "semgrep".to_string()]);
}

#[test]
fn no_update_db_clears_prior_detector_rows() {
    let tmp = tempfile::NamedTempFile::new().expect("tempfile");

    let f1 = Finding::new("OLD_FIND", Layer::Apk, Severity::High, "old detail");
    write_findings_db_with_run(
        std::slice::from_ref(&f1),
        tmp.path(),
        Some("run-1"),
        Some("basic"),
        true,
    )
    .expect("seed");

    let f2 = Finding::new("NEW_FIND", Layer::Apk, Severity::High, "new detail");
    let n = write_findings_db_with_run(
        std::slice::from_ref(&f2),
        tmp.path(),
        Some("run-2"),
        Some("basic"),
        false, // <-- one-shot
    )
    .expect("one-shot");
    assert_eq!(n, 1);

    let conn = rusqlite::Connection::open(tmp.path()).expect("open");
    let total: i64 = conn
        .query_row("SELECT COUNT(*) FROM findings", [], |r| r.get(0))
        .expect("count");
    assert_eq!(total, 1, "one-shot mode replaced prior rows");
    let only_id: String = conn
        .query_row("SELECT id_tag FROM findings", [], |r| r.get(0))
        .expect("id_tag");
    assert_eq!(only_id, "NEW_FIND");
}

#[test]
fn legacy_write_findings_db_shim_still_works() {
    // The pre-modular-modes write_findings_db API has callers in
    // `tests/db_v2_to_v3_migration.rs::write_credentials_db_captures_verified_field`
    // and the threat-model envelope writer. This test pins the shim's
    // backward-compatible behavior — runs the same path through the new
    // `_with_run` body with run_id=None / mode=None.
    let tmp = tempfile::NamedTempFile::new().expect("tempfile");
    let f = Finding::new("LEGACY", Layer::Apk, Severity::High, "legacy detail");

    let n = write_findings_db(std::slice::from_ref(&f), tmp.path()).expect("legacy shim");
    assert_eq!(n, 1);

    let conn = rusqlite::Connection::open(tmp.path()).expect("open");
    let (run_id, mode_col): (Option<String>, Option<String>) = conn
        .query_row(
            "SELECT run_id, mode FROM findings WHERE id_tag = 'LEGACY'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("row");
    assert!(run_id.is_none(), "legacy shim leaves run_id NULL");
    assert!(mode_col.is_none(), "legacy shim leaves mode NULL");
}

#[test]
fn audit_mode_dispatch_basic_skips_semgrep_extraction() {
    // Sanity: AuditMode flag accessors must agree with the documented
    // semantics. (The CLI / MCP integration is
    // exercised at a higher level; the unit-level guarantee here is that
    // the contract enum's flags are not flipped.)
    use droidsaw_cli_contract::AuditMode;
    assert!(!AuditMode::Basic.runs_semgrep());
    assert!(!AuditMode::Basic.runs_trufflehog());
    assert!(AuditMode::Full.runs_semgrep());
    assert!(AuditMode::Full.runs_trufflehog());
    assert!(AuditMode::Semgrep.runs_semgrep());
    assert!(!AuditMode::Semgrep.runs_trufflehog());
    assert!(!AuditMode::Trufflehog.runs_semgrep());
    assert!(AuditMode::Trufflehog.runs_trufflehog());
}
