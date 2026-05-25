//! Regression test for `db-taint-flows-func-id-fix.md`.
//!
//! Acceptance gate: every `taint_flows` row produced by the audit path
//! must carry the real function ID in the typed `func_id` column, not 0.
//! Today the column always reads 0 because `write_taint_flows_db`
//! reverse-parses the func_id from the detail-string substring `(func
//! #0xN; ...)` and the parser falls through `unwrap_or(0)` on the `;`
//! suffix. The fix: the 3 finding-factories (`taint_finding_to_finding`,
//! `hbc_taint_to_finding`, `bridge_taint_to_finding`) call `.with_func()`
//! to set the typed `Finding.func_id` field; `write_taint_flows_db` reads
//! it directly instead of reverse-parsing.
//!
//! Test plan:
//!   1. Build a DEX_TAINT_FLOW Finding with `.with_func(0x176d5)` and a
//!      detail string carrying the matching `func #0x176d5; ...` substring.
//!   2. write_findings_db + write_taint_flows_db.
//!   3. Assert `taint_flows.func_id` == 0x176d5 (not 0).
//!   4. Assert the cross-row invariant: lowercase-hex of func_id appears
//!      in the matching findings.detail row.

use droidsaw_common::{Finding, Layer, Severity};

fn make_dex_taint_finding(func_id: u32) -> Finding {
    let detail = format!(
        "intra-method taint: IntentExtra → WebViewLoadUrl (func #{:#x}; interprocedural cross-DEX depth 4)",
        func_id
    );
    Finding::new("DEX_TAINT_FLOW", Layer::Dex, Severity::High, detail)
        .with_cwe(79)
        .with_func(func_id)
}

fn make_hbc_taint_finding(func_id: u32) -> Finding {
    let detail = format!("hbc taint: JsParam → WebViewLoadUrl (func #{:#x})", func_id);
    Finding::new("HBC_TAINT_FLOW", Layer::Hbc, Severity::High, detail)
        .with_cwe(79)
        .with_func(func_id)
}

fn make_bridge_taint_finding(func_id: u32) -> Finding {
    let detail = format!(
        "bridge taint: ReactBridgeParam[fetchSecret] → WebViewLoadUrl (func #{:#x})",
        func_id
    );
    Finding::new("BRIDGE_TAINT_FLOW", Layer::Dex, Severity::High, detail)
        .with_cwe(79)
        .with_func(func_id)
}

#[test]
fn taint_flows_func_id_column_carries_real_id_not_zero() {
    let tmp = tempfile::NamedTempFile::new().expect("tempfile");
    let findings = [
        make_dex_taint_finding(0x176d5),
        make_hbc_taint_finding(0x662),
        make_bridge_taint_finding(0x663),
    ];

    droidsaw::commands::write_findings_db(&findings, tmp.path()).expect("write_findings_db");
    let n = droidsaw::commands::write_taint_flows_db(&findings, tmp.path())
        .expect("write_taint_flows_db");
    assert_eq!(n, 3);

    let conn = rusqlite::Connection::open(tmp.path()).expect("open back");
    let mut stmt = conn
        .prepare("SELECT func_id FROM taint_flows ORDER BY rowid")
        .expect("prepare");
    let func_ids: Vec<i64> = stmt
        .query_map([], |r| r.get(0))
        .expect("query")
        .map(|r| r.expect("row"))
        .collect();
    assert_eq!(func_ids, vec![0x176d5, 0x662, 0x663]);
}

#[test]
fn taint_flows_func_id_matches_detail_hex_substring_invariant() {
    // The load-bearing assertion: for every taint_flows row, the
    // lowercase hex of `func_id` must appear in the corresponding
    // `findings.detail` row. Pins the typed-column-vs-detail-string
    // consistency invariant — a future regression that re-introduces
    // the round-trip-via-string parsing
    // would break this gauge.
    let tmp = tempfile::NamedTempFile::new().expect("tempfile");
    let findings = [
        make_dex_taint_finding(0x1234),
        make_hbc_taint_finding(0xdeadbeef),
        make_bridge_taint_finding(0xa),
    ];

    droidsaw::commands::write_findings_db(&findings, tmp.path()).expect("write_findings_db");
    droidsaw::commands::write_taint_flows_db(&findings, tmp.path())
        .expect("write_taint_flows_db");

    let conn = rusqlite::Connection::open(tmp.path()).expect("open back");
    let mut stmt = conn
        .prepare(
            "SELECT t.func_id, f.detail FROM taint_flows t \
             JOIN findings f ON f.rowid = t.rowid \
             ORDER BY t.rowid",
        )
        .expect("prepare join");
    let rows: Vec<(i64, String)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .expect("query")
        .map(|r| r.expect("row"))
        .collect();
    assert_eq!(rows.len(), 3);
    for (func_id, detail) in &rows {
        let hex = format!("{:#x}", func_id);
        assert!(
            detail.contains(&hex),
            "func_id {} should appear in detail substring; detail = {:?}",
            hex,
            detail,
        );
        assert_ne!(*func_id, 0, "func_id must not be zero — was the round-trip-via-string regression reintroduced?");
    }
}
