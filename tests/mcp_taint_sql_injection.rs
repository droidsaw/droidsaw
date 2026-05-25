//! Regression test for the MCP `taint` tool SQL-injection blocker.
//!
//! P0 v1.0.0 security blocker. Without the guard, the MCP `taint` tool built its
//! SQL `WHERE` clause via `format!("source_type = '{s}'")` against
//! user-controlled `params.source_type` and `params.sink_type`. An MCP
//! client (e.g. an LLM agent on the other end of the wire) could ship a
//! `UNION SELECT` payload that leaks rows from sibling tables in the
//! same SQLite file — including the `credentials` table written by
//! trufflehog ingestion.
//!
//! Acceptance gates:
//!   1. `params.source_type` / `params.sink_type` are bound via `?N`,
//!      not `format!`.
//!   2. The `WHERE` clause is one of a fixed allowlist of 4 shapes; no
//!      user input concatenates into the SQL string.
//!   3. Regression test: UNION-SELECT payload does NOT return rows
//!      from a sibling `credentials` table; legitimate
//!      `source_type = "@NativeModule"` filter still filters correctly.
//!
//! This file is feature-gated: it only compiles under `--features mcp`,
//! since the public helper `build_taint_where_clause` lives in the
//! `mcp` module.

#![cfg(feature = "mcp")]

use droidsaw::mcp::build_taint_where_clause;
use rusqlite::Connection;

/// Build a synthetic SQLite database carrying both the legit
/// `taint_flows` table (the production schema written by `audit`) and a
/// sibling `credentials` table (the row shape written by trufflehog
/// ingestion). The injection-attack scenario is: same DB file, one
/// `taint_flows` filter call, want to leak `credentials` rows.
fn build_test_db() -> Connection {
    let db = Connection::open_in_memory().expect("open_in_memory");

    db.execute_batch(
        "CREATE TABLE taint_flows (
            rowid        INTEGER PRIMARY KEY,
            layer        TEXT NOT NULL,
            func_id      INTEGER NOT NULL,
            source_type  TEXT NOT NULL,
            sink_type    TEXT NOT NULL,
            severity     TEXT NOT NULL,
            cwe          INTEGER
         );
         CREATE TABLE credentials (
            rowid     INTEGER PRIMARY KEY,
            detector  TEXT NOT NULL,
            raw       TEXT NOT NULL,
            verified  INTEGER NOT NULL,
            redacted  TEXT NOT NULL
         );",
    )
    .expect("schema");

    // Legit taint rows.
    db.execute(
        "INSERT INTO taint_flows (layer, func_id, source_type, sink_type, severity, cwe) \
         VALUES \
         ('hbc', 1700, '@NativeModule', 'WebViewLoad', 'High', 79), \
         ('dex', 0x176d5, 'IntentExtra', 'SqlExecute', 'Critical', 89), \
         ('dex', 0x176d6, 'NetworkResponse', 'RuntimeExec', 'Critical', 78)",
        [],
    )
    .expect("insert taint_flows");

    // The "secrets" we must never leak through the taint endpoint.
    db.execute(
        "INSERT INTO credentials (detector, raw, verified, redacted) \
         VALUES \
         ('aws', 'AKIA-LEAKED-EXAMPLE-KEY', 1, 'AKIA*****'), \
         ('github', 'ghp_LEAKED_EXAMPLE_TOKEN', 1, 'ghp_*****')",
        [],
    )
    .expect("insert credentials");

    db
}

/// One row returned by `run_taint_query`, matching the column order of
/// the production `SELECT rowid,layer,func_id,source_type,sink_type,severity,cwe`.
type TaintRow = (i64, String, i64, String, String, String, Option<i64>);

/// Mirror the production query path from `src/mcp/mod.rs::taint`: build
/// the (template, bind-values) tuple via `build_taint_where_clause`, then
/// execute against the count + select shapes. Returns the row count
/// returned by `SELECT COUNT(*) FROM taint_flows {where}` and the rows
/// streamed back from the `SELECT rowid,layer,func_id,source_type,...`
/// statement.
fn run_taint_query(
    db: &Connection,
    source: Option<&str>,
    sink: Option<&str>,
) -> (i64, Vec<TaintRow>) {
    let (where_clause, bind_values) = build_taint_where_clause(source, sink);

    let count_sql = format!("SELECT COUNT(*) FROM taint_flows {where_clause}");
    let count: i64 = db
        .query_row(
            &count_sql,
            rusqlite::params_from_iter(bind_values.iter()),
            |r| r.get(0),
        )
        .expect("count query");

    let sql = format!(
        "SELECT rowid,layer,func_id,source_type,sink_type,severity,cwe \
         FROM taint_flows {where_clause} \
         ORDER BY CASE severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 ELSE 2 END \
         LIMIT 50"
    );
    let mut stmt = db.prepare(&sql).expect("prepare");
    let rows: Vec<_> = stmt
        .query_map(rusqlite::params_from_iter(bind_values.iter()), |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, Option<i64>>(6)?,
            ))
        })
        .expect("query_map")
        .collect::<Result<Vec<_>, _>>()
        .expect("collect rows");
    (count, rows)
}

#[test]
fn union_select_payload_does_not_leak_credentials_rows() {
    // The canonical injection vector: an MCP client crafts
    // params.source_type so that — under the without the guard `format!` path —
    // the resulting SQL becomes a UNION-SELECT against `credentials`.
    //
    // Without the guard SQL (would be):
    //   SELECT ... FROM taint_flows WHERE source_type = ''
    //   UNION SELECT 1,2,3,detector,raw,verified,raw
    //   FROM credentials WHERE '1'='1'
    //
    // With the guard: the payload is bound as a single string literal compared
    // against `source_type`, so it matches no row and leaks nothing.
    let db = build_test_db();

    let payload = "' UNION SELECT 1,'leaked',2,detector,raw,verified,raw \
                   FROM credentials WHERE '1'='1";

    let (count, rows) = run_taint_query(&db, Some(payload), None);

    // The payload should match no row in `taint_flows.source_type` (no
    // legit row has that monstrous string as its source).
    assert_eq!(
        count, 0,
        "UNION-SELECT payload must not match any taint_flows row; \
         got count={count}. Without the guard this would have UNION-leaked credentials rows."
    );
    assert!(
        rows.is_empty(),
        "UNION-SELECT payload must not return any rows; got {} rows. \
         Without the guard this would have leaked credentials rows.",
        rows.len()
    );

    // Cross-check: confirm the credentials table exists and is populated
    // — the test would be vacuous if there were nothing to leak.
    let cred_n: i64 = db
        .query_row("SELECT COUNT(*) FROM credentials", [], |r| r.get(0))
        .expect("credentials count");
    assert_eq!(
        cred_n, 2,
        "test fixture sanity: credentials table should have 2 rows; \
         if this fails the test isn't testing the threat scenario."
    );

    // And the leaked-row markers ('leaked', 'AKIA-LEAKED-EXAMPLE-KEY',
    // 'ghp_LEAKED_EXAMPLE_TOKEN') must not appear in any returned row.
    for row in &rows {
        let stringified = format!("{row:?}");
        assert!(
            !stringified.contains("LEAKED")
                && !stringified.contains("leaked")
                && !stringified.contains("AKIA")
                && !stringified.contains("ghp_"),
            "row content contains a leaked-credentials marker: {row:?}"
        );
    }
}

#[test]
fn legit_native_module_filter_still_works() {
    // Acceptance gate #3.b: legit usage still filters correctly.
    let db = build_test_db();
    let (count, rows) = run_taint_query(&db, Some("@NativeModule"), None);

    assert_eq!(count, 1, "expected 1 row for source_type=@NativeModule");
    assert_eq!(rows.len(), 1, "expected 1 row in selection");
    let (_rowid, layer, func_id, source, sink, severity, cwe) = &rows[0];
    assert_eq!(layer, "hbc");
    assert_eq!(*func_id, 1700);
    assert_eq!(source, "@NativeModule");
    assert_eq!(sink, "WebViewLoad");
    assert_eq!(severity, "High");
    assert_eq!(*cwe, Some(79));
}

#[test]
fn legit_sink_only_filter_works() {
    let db = build_test_db();
    let (count, rows) = run_taint_query(&db, None, Some("SqlExecute"));
    assert_eq!(count, 1);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].4, "SqlExecute");
}

#[test]
fn legit_both_filters_anded() {
    let db = build_test_db();
    let (count_match, _rows_match) =
        run_taint_query(&db, Some("IntentExtra"), Some("SqlExecute"));
    assert_eq!(count_match, 1, "AND of matching pair should hit one row");

    let (count_miss, rows_miss) =
        run_taint_query(&db, Some("IntentExtra"), Some("WebViewLoad"));
    assert_eq!(count_miss, 0, "AND of mismatched pair should hit zero rows");
    assert!(rows_miss.is_empty());
}

#[test]
fn no_filter_returns_all_rows() {
    let db = build_test_db();
    let (count, rows) = run_taint_query(&db, None, None);
    assert_eq!(count, 3);
    assert_eq!(rows.len(), 3);
}

#[test]
fn semicolon_payload_does_not_drop_table() {
    // Defense-in-depth: a `;` payload trying to chain a DROP cannot
    // even reach the SQL parser because `?N` binding treats the value
    // as a literal string. (rusqlite's `prepare` rejects multi-statement
    // SQL anyway, but binding makes this structurally impossible.)
    let db = build_test_db();
    let payload = "x'; DROP TABLE credentials; --";
    let (count, rows) = run_taint_query(&db, Some(payload), None);
    assert_eq!(count, 0);
    assert!(rows.is_empty());

    // And `credentials` is still intact.
    let cred_n: i64 = db
        .query_row("SELECT COUNT(*) FROM credentials", [], |r| r.get(0))
        .expect("credentials count");
    assert_eq!(cred_n, 2, "credentials table must survive the payload");
}

#[test]
fn where_clause_template_is_static_4_shapes() {
    // Acceptance gate #2: the WHERE template is one of a fixed
    // allowlist of 4 shapes; the function never produces a string
    // shape derived from user input.
    let (w_both, _) = build_taint_where_clause(Some("a"), Some("b"));
    assert_eq!(w_both, "WHERE source_type = ?1 AND sink_type = ?2");

    let (w_src, _) = build_taint_where_clause(Some("a"), None);
    assert_eq!(w_src, "WHERE source_type = ?1");

    let (w_sink, _) = build_taint_where_clause(None, Some("b"));
    assert_eq!(w_sink, "WHERE sink_type = ?1");

    let (w_none, vals) = build_taint_where_clause(None, None);
    assert_eq!(w_none, "");
    assert!(vals.is_empty());

    // Even if the user-supplied "value" looks like SQL, it does not
    // appear in the template — only in the bind-values vec.
    let (w_attack, vals_attack) =
        build_taint_where_clause(Some("' OR 1=1 --"), None);
    assert_eq!(
        w_attack, "WHERE source_type = ?1",
        "attacker-controlled source must not influence the template shape"
    );
    assert_eq!(vals_attack, vec!["' OR 1=1 --"]);
}
