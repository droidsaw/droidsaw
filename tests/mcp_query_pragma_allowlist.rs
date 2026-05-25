//! Regression test for the MCP `query` PRAGMA allowlist.
//!
//! Acceptance gates:
//!  1. `query` accepts `PRAGMA table_info(<t>)` / `index_list(<t>)` /
//!     `foreign_key_list(<t>)` (read-only schema introspection).
//!  2. Side-effecting PRAGMAs stay rejected — the rejection list is
//!     pinned by a closed-feedback test.
//!  3. SELECT-only invariant for non-PRAGMA SQL is preserved.
//!  4. Validator returns typed `Err`, no panics.
//!
//! Implementation surface: the pure boundary validator
//! `droidsaw::mcp::is_allowed_query_sql(&str) -> Result<(), &'static str>`.
//! Testing the validator directly pins the load-bearing allowlist
//! without needing a live MCP transport or a real audit DB; the
//! handler in `src/mcp/mod.rs` is a thin caller that maps `Err`
//! into `McpError::invalid_params`.

#![cfg(feature = "mcp")]

use droidsaw::mcp::is_allowed_query_sql;

// ── allowlist (positive cases) ───────────────────────────────────────

#[test]
fn select_is_allowed() {
    assert!(is_allowed_query_sql("SELECT * FROM findings").is_ok());
    assert!(is_allowed_query_sql("select 1").is_ok());
    assert!(is_allowed_query_sql("  SELECT name FROM sqlite_master").is_ok());
}

#[test]
fn pragma_table_info_is_allowed() {
    assert!(is_allowed_query_sql("PRAGMA table_info(taint_flows)").is_ok());
    assert!(is_allowed_query_sql("pragma table_info(findings)").is_ok());
    assert!(is_allowed_query_sql("  PRAGMA table_info(credentials)").is_ok());
}

#[test]
fn pragma_index_list_is_allowed() {
    assert!(is_allowed_query_sql("PRAGMA index_list(findings)").is_ok());
    assert!(is_allowed_query_sql("pragma index_list(taint_flows)").is_ok());
}

#[test]
fn pragma_table_xinfo_is_allowed() {
    // Extended column info: same shape as table_info plus a `hidden`
    // column. Read-only; required alongside the other three PRAGMAs.
    assert!(is_allowed_query_sql("PRAGMA table_xinfo(findings)").is_ok());
    assert!(is_allowed_query_sql("pragma table_xinfo(taint_flows)").is_ok());
}

#[test]
fn pragma_foreign_key_list_is_allowed() {
    assert!(is_allowed_query_sql("PRAGMA foreign_key_list(taint_flows)").is_ok());
    assert!(is_allowed_query_sql("pragma foreign_key_list(findings)").is_ok());
}

// ── rejection list (closed-feedback gauge) ───────────────────────────

/// Side-effecting PRAGMAs that must always reject. This array is the
/// closed-feedback that proves the allowlist is actually a closed set
/// against state-mutating PRAGMAs. Adding a new entry to the allowlist
/// must not silently let any of these pass.
const SIDE_EFFECTING_PRAGMAS: &[&str] = &[
    "PRAGMA writable_schema = ON",
    "PRAGMA writable_schema = 1",
    "PRAGMA journal_mode = WAL",
    "PRAGMA journal_mode = DELETE",
    "PRAGMA defer_foreign_keys = 1",
    "PRAGMA foreign_keys = OFF",
    "PRAGMA foreign_keys = ON",
    "PRAGMA secure_delete = ON",
    "PRAGMA synchronous = OFF",
    "PRAGMA temp_store = MEMORY",
    "PRAGMA cache_size = -2000",
    "PRAGMA locking_mode = EXCLUSIVE",
    "PRAGMA auto_vacuum = FULL",
    "PRAGMA recursive_triggers = ON",
    "PRAGMA case_sensitive_like = ON",
];

#[test]
fn side_effecting_pragmas_are_rejected() {
    for sql in SIDE_EFFECTING_PRAGMAS {
        assert!(
            is_allowed_query_sql(sql).is_err(),
            "side-effecting PRAGMA {sql:?} must be rejected by the validator",
        );
    }
}

#[test]
fn pragma_assignment_form_rejected_even_for_allowlisted_names() {
    // Closing off the assignment form unconditionally — even though
    // SQLite treats `PRAGMA table_info = 1` as a no-op (and not a
    // mutation), keeping the assignment-form rejection categorical
    // shrinks the rejection-rule surface from "exhaustive list of
    // mutating PRAGMAs" to "no `=` allowed", which is structural and
    // therefore harder to regress.
    assert!(is_allowed_query_sql("PRAGMA table_info = 1").is_err());
    assert!(is_allowed_query_sql("PRAGMA index_list = 1").is_err());
    assert!(is_allowed_query_sql("PRAGMA foreign_key_list = 1").is_err());
}

#[test]
fn pragma_outside_allowlist_rejected() {
    // Read-only PRAGMAs that are NOT on the allowlist should still
    // reject. Future maintainers extending the allowlist must edit
    // both the validator and this regression to opt them in
    // explicitly.
    assert!(is_allowed_query_sql("PRAGMA database_list").is_err());
    assert!(is_allowed_query_sql("PRAGMA database_list()").is_err());
    assert!(is_allowed_query_sql("PRAGMA collation_list").is_err());
    assert!(is_allowed_query_sql("PRAGMA index_info(some_index)").is_err());
    assert!(is_allowed_query_sql("PRAGMA compile_options").is_err());
    assert!(is_allowed_query_sql("PRAGMA integrity_check").is_err());
}

#[test]
fn pragma_without_argument_rejected() {
    assert!(is_allowed_query_sql("PRAGMA table_info").is_err());
    assert!(is_allowed_query_sql("PRAGMA table_info()").is_err());
    assert!(is_allowed_query_sql("PRAGMA index_list()").is_err());
}

#[test]
fn pragma_with_trailing_statement_rejected() {
    // Defense-in-depth: SQL injection that piggy-backs a write after
    // a valid PRAGMA must not slip through. The validator rejects any
    // non-whitespace content past the closing paren.
    assert!(
        is_allowed_query_sql("PRAGMA table_info(findings); DROP TABLE findings").is_err(),
    );
    assert!(
        is_allowed_query_sql("PRAGMA table_info(findings) DROP TABLE findings").is_err(),
    );
}

#[test]
fn pragmatic_prefix_is_not_pragma() {
    // The validator must require a whitespace separator after `pragma`
    // so that identifiers like `pragmatic_view` don't accidentally
    // open the PRAGMA branch.
    assert!(is_allowed_query_sql("pragmatic_view stuff").is_err());
    assert!(is_allowed_query_sql("pragma_x(y)").is_err());
}

// ── non-PRAGMA writes (preserved invariant) ──────────────────────────

#[test]
fn non_pragma_writes_remain_rejected() {
    let writes = [
        "INSERT INTO findings VALUES (1)",
        "UPDATE findings SET severity = 'Low'",
        "DELETE FROM findings",
        "DROP TABLE findings",
        "DROP VIEW credentials",
        "CREATE TABLE x (a INTEGER)",
        "ALTER TABLE findings ADD COLUMN x INTEGER",
        "ATTACH DATABASE 'evil.db' AS evil",
        "DETACH DATABASE evil",
        "REPLACE INTO findings VALUES (1)",
        "BEGIN",
        "COMMIT",
        "VACUUM",
        "ANALYZE",
        "REINDEX",
    ];
    for sql in writes {
        assert!(
            is_allowed_query_sql(sql).is_err(),
            "write/DDL {sql:?} must remain rejected after the PRAGMA allowlist lands",
        );
    }
}

#[test]
fn empty_and_whitespace_rejected() {
    assert!(is_allowed_query_sql("").is_err());
    assert!(is_allowed_query_sql("   ").is_err());
    assert!(is_allowed_query_sql("\n\t").is_err());
}

#[test]
fn rejection_message_is_actionable() {
    // The rejection reason must mention the allowlist explicitly so
    // callers know where to look. The prior message was "only SELECT
    // statements are permitted"; the new shape names PRAGMAs.
    let err = is_allowed_query_sql("INSERT INTO x VALUES (1)").unwrap_err();
    assert!(
        err.contains("SELECT") && err.contains("PRAGMA"),
        "rejection message should name both SELECT and PRAGMA; got {err:?}",
    );
}

// ── live SQLite execution check (acceptance gate #1) ─────────────────
//
// The validator gate is half the contract. The other half is that the
// handler's downstream code path (rusqlite `prepare` + `query_map` over
// columns) actually executes a `PRAGMA table_info` correctly and
// returns the documented column shape. Mirroring the
// `db_v2_to_v3_migration.rs` precedent: open in-memory DB, exercise
// the SQL through the same column-projection logic the handler uses,
// assert the documented column set surfaces.

#[test]
fn pragma_table_info_executes_against_live_sqlite() {
    let conn = rusqlite::Connection::open_in_memory().expect("in-memory DB");
    conn.execute_batch(
        "CREATE TABLE taint_flows (
            id INTEGER PRIMARY KEY,
            source_finding_id INTEGER NOT NULL,
            sink_finding_id INTEGER NOT NULL,
            func_id INTEGER,
            severity TEXT
        )",
    )
    .expect("create table");

    // Validator must accept this exact SQL string — same shape callers
    // pass to the MCP `query` tool.
    let sql = "PRAGMA table_info(taint_flows)";
    assert!(
        is_allowed_query_sql(sql).is_ok(),
        "the live-execution shape must clear the validator gate",
    );

    // Mirror the handler's downstream loop (`stmt.query_map` over a
    // generic column projection). PRAGMA table_info is documented to
    // return rows of (cid, name, type, notnull, dflt_value, pk).
    let mut stmt = conn.prepare(sql).expect("prepare PRAGMA");
    let col_count = stmt.column_count();
    assert_eq!(
        col_count, 6,
        "PRAGMA table_info returns 6 columns: cid, name, type, notnull, dflt_value, pk",
    );

    let names: Vec<String> = stmt
        .query_map([], |row| {
            row.get::<_, String>(1) // column index 1 = name
        })
        .expect("query_map")
        .filter_map(Result::ok)
        .collect();
    let expected = ["id", "source_finding_id", "sink_finding_id", "func_id", "severity"];
    assert_eq!(names.len(), expected.len(), "row count matches column count");
    for col in expected {
        assert!(
            names.iter().any(|n| n == col),
            "table_info should surface column {col:?}; got {names:?}",
        );
    }
}

#[test]
fn pragma_index_list_executes_against_live_sqlite() {
    let conn = rusqlite::Connection::open_in_memory().expect("in-memory DB");
    conn.execute_batch(
        "CREATE TABLE findings (
            id INTEGER PRIMARY KEY,
            severity TEXT,
            cwe INTEGER
        );
         CREATE INDEX idx_findings_severity ON findings(severity);
         CREATE INDEX idx_findings_cwe ON findings(cwe);",
    )
    .expect("create table + indices");

    let sql = "PRAGMA index_list(findings)";
    assert!(is_allowed_query_sql(sql).is_ok());

    let mut stmt = conn.prepare(sql).expect("prepare");
    // Per SQLite docs: PRAGMA index_list returns (seq, name, unique, origin, partial).
    assert_eq!(stmt.column_count(), 5);
    let index_names: Vec<String> = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .expect("query_map")
        .filter_map(Result::ok)
        .collect();
    assert!(index_names.iter().any(|n| n == "idx_findings_severity"));
    assert!(index_names.iter().any(|n| n == "idx_findings_cwe"));
}
