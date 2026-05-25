//! Round-trip test for the v6 cross-layer-taint persistence path.
//!
//! Builds a stitcher-shaped `CROSS_LAYER_TAINT_FLOW` `Finding` carrying a
//! `CrossLayerTaintFinding<MethodIdx>` JSON payload in `Finding.extra`,
//! writes it through `write_cross_layer_taint_flows_db`, and asserts the
//! columns, FTS5 contentless index, and `cross_layer_taint_critical`
//! view all surface the typed payload.
//!
//! Symmetry with `composite_to_finding` in `commands/mod.rs` is the
//! load-bearing invariant: the writer deserializes `Finding.extra` via
//! the same `serde_json::from_str::<CrossLayerTaintFinding<MethodIdx>>`
//! call that the emit-side serializes against. Drift between the type
//! definition and either path would surface as a missing row here.

use droidsaw::commands::{ensure_findings_db_schema, write_cross_layer_taint_flows_db, write_findings_db};
use droidsaw_common::analysis::{TaintSink, TaintSource};
use droidsaw_common::cross_layer_taint::{
    BridgeEdge, CrossLayerTaintFinding, NativeModuleMethodName, NativeModuleName,
};
use droidsaw_common::{Finding, Layer, Severity};
use droidsaw_dex::ids::MethodIdx;

fn composite_finding(
    js_module: &str,
    js_method: &str,
    sink: TaintSink,
    severity: Severity,
    cwe: u16,
    native_class: &str,
    native_sig: &str,
) -> Finding {
    let c: CrossLayerTaintFinding<MethodIdx> = CrossLayerTaintFinding {
        js_source: TaintSource::InputFieldValue,
        js_func_id: 7,
        bridge: BridgeEdge {
            js_module: NativeModuleName::try_new(js_module.into()).expect("non-empty"),
            js_method: NativeModuleMethodName::try_new(js_method.into()).expect("non-empty"),
            dex_idx: 1,
            method_idx: MethodIdx(12345),
        },
        native_sink: sink,
        native_func_id: 42,
        native_class_descriptor: Some(native_class.into()),
        native_method_signature: Some(native_sig.into()),
        severity,
        cwe: Some(cwe),
    };
    let extra = serde_json::to_string(&c).expect("serialize composite");
    Finding::new(
        "CROSS_LAYER_TAINT_FLOW",
        Layer::Dex,
        severity,
        format!("cross-layer taint: composite #{}", js_module),
    )
    .with_extra(extra)
    .with_func(42)
    .with_cwe(cwe)
}

#[test]
fn write_cross_layer_taint_flows_db_persists_columns() {
    let tmp = tempfile::NamedTempFile::new().expect("tempfile");
    ensure_findings_db_schema(tmp.path()).expect("schema bootstrap");

    let f = composite_finding(
        "Crypto",
        "encrypt",
        TaintSink::RuntimeExec,
        Severity::Critical,
        95,
        "Lcom/example/CryptoModule;",
        "encrypt(Ljava/lang/String;)V",
    );

    let n = write_cross_layer_taint_flows_db(std::slice::from_ref(&f), tmp.path())
        .expect("writer");
    assert_eq!(n, 1, "exactly one composite inserted");

    let conn = rusqlite::Connection::open(tmp.path()).expect("re-open");

    // Typed-column projection — every CrossLayerTaintFinding field must
    // round-trip into the named column.
    let row: (
        String,        // js_module
        String,        // js_method
        i64,           // dex_idx
        i64,           // method_idx
        i64,           // js_func_id
        i64,           // native_func_id
        Option<String>, // native_class_descriptor
        Option<String>, // native_method_signature
        String,        // source_type
        String,        // sink_type
        String,        // severity
        Option<i64>,   // cwe
    ) = conn
        .query_row(
            "SELECT js_module, js_method, dex_idx, method_idx, js_func_id, \
                    native_func_id, native_class_descriptor, native_method_signature, \
                    source_type, sink_type, severity, cwe \
             FROM cross_layer_taint_flows",
            [],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    r.get(9)?,
                    r.get(10)?,
                    r.get(11)?,
                ))
            },
        )
        .expect("single row");

    assert_eq!(row.0, "Crypto");
    assert_eq!(row.1, "encrypt");
    assert_eq!(row.2, 1);
    assert_eq!(row.3, 12345);
    assert_eq!(row.4, 7);
    assert_eq!(row.5, 42);
    assert_eq!(row.6.as_deref(), Some("Lcom/example/CryptoModule;"));
    assert_eq!(row.7.as_deref(), Some("encrypt(Ljava/lang/String;)V"));
    assert_eq!(row.8, "InputFieldValue");
    assert_eq!(row.9, "RuntimeExec");
    assert_eq!(row.10, "Critical");
    assert_eq!(row.11, Some(95));
}

#[test]
fn write_cross_layer_taint_flows_db_skips_non_composite_findings() {
    let tmp = tempfile::NamedTempFile::new().expect("tempfile");
    ensure_findings_db_schema(tmp.path()).expect("schema bootstrap");

    // Filter contract: only `id == CROSS_LAYER_TAINT_FLOW` rows are
    // inserted; legacy taint IDs and arbitrary findings are dropped from
    // this writer's input.
    let composite = composite_finding(
        "Storage",
        "write",
        TaintSink::FileWrite { path_pattern: "/data/local/tmp".into() },
        Severity::High,
        532,
        "Lcom/example/StorageModule;",
        "write(Ljava/lang/String;)V",
    );
    let unrelated = Finding::new(
        "HBC_TAINT_FLOW",
        Layer::Hbc,
        Severity::Medium,
        "hbc taint",
    );

    let n = write_cross_layer_taint_flows_db(&[composite, unrelated], tmp.path())
        .expect("writer");
    assert_eq!(n, 1, "only the composite row counts");

    let conn = rusqlite::Connection::open(tmp.path()).expect("re-open");
    let total: i64 = conn
        .query_row("SELECT COUNT(*) FROM cross_layer_taint_flows", [], |r| r.get(0))
        .expect("count");
    assert_eq!(total, 1);
}

#[test]
fn write_cross_layer_taint_flows_db_skips_malformed_extra() {
    // Defensive parse path: a `CROSS_LAYER_TAINT_FLOW` finding whose
    // `Finding.extra` is not a valid `CrossLayerTaintFinding<MethodIdx>`
    // JSON payload is silently skipped — survival over panic. This
    // matches the hardening discipline for the audit-DB write path.
    let tmp = tempfile::NamedTempFile::new().expect("tempfile");
    ensure_findings_db_schema(tmp.path()).expect("schema bootstrap");

    let mut bad = Finding::new(
        "CROSS_LAYER_TAINT_FLOW",
        Layer::Dex,
        Severity::Critical,
        "composite with broken extra",
    );
    bad = bad.with_extra("{\"not\": \"a composite\"}".into());

    let no_extra = Finding::new(
        "CROSS_LAYER_TAINT_FLOW",
        Layer::Dex,
        Severity::Critical,
        "composite with no extra",
    );

    let n = write_cross_layer_taint_flows_db(&[bad, no_extra], tmp.path())
        .expect("writer must not panic");
    assert_eq!(n, 0);
}

#[test]
fn write_cross_layer_taint_flows_db_populates_fts_index() {
    let tmp = tempfile::NamedTempFile::new().expect("tempfile");
    ensure_findings_db_schema(tmp.path()).expect("schema bootstrap");

    let f = composite_finding(
        "Keychain",
        "getInternetKey",
        TaintSink::LogOutput,
        Severity::High,
        532,
        "Lcom/example/KeychainModule;",
        "getInternetKey(Ljava/lang/String;)Ljava/lang/String;",
    );
    write_cross_layer_taint_flows_db(std::slice::from_ref(&f), tmp.path()).expect("writer");

    let conn = rusqlite::Connection::open(tmp.path()).expect("re-open");

    // FTS5 contentless table: every searchable column projection must
    // surface in `MATCH`. The writer issues a `'rebuild'` after commit
    // so reads see freshly-inserted rows.
    let hits: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM cross_layer_taint_flows_fts WHERE cross_layer_taint_flows_fts MATCH 'Keychain'",
            [],
            |r| r.get(0),
        )
        .expect("FTS5 match on js_module");
    assert!(hits >= 1, "FTS5 MATCH 'Keychain' should surface the row");

    let hits_sink: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM cross_layer_taint_flows_fts WHERE cross_layer_taint_flows_fts MATCH 'LogOutput'",
            [],
            |r| r.get(0),
        )
        .expect("FTS5 match on sink_type");
    assert!(hits_sink >= 1, "FTS5 MATCH on sink_type should surface the row");
}

#[test]
fn cross_layer_taint_critical_view_filters_by_severity() {
    let tmp = tempfile::NamedTempFile::new().expect("tempfile");
    ensure_findings_db_schema(tmp.path()).expect("schema bootstrap");

    // Three composites: Critical / High / Medium. The view must return
    // exactly the first two, ordered with Critical first.
    let crit = composite_finding(
        "Crypto",
        "decrypt",
        TaintSink::RuntimeExec,
        Severity::Critical,
        95,
        "Lcom/example/CryptoModule;",
        "decrypt(Ljava/lang/String;)V",
    );
    let high = composite_finding(
        "Storage",
        "write",
        TaintSink::FileWrite { path_pattern: "/data/local/tmp".into() },
        Severity::High,
        532,
        "Lcom/example/StorageModule;",
        "write(Ljava/lang/String;)V",
    );
    let medium = composite_finding(
        "Diag",
        "log",
        TaintSink::LogOutput,
        Severity::Medium,
        532,
        "Lcom/example/DiagModule;",
        "log(Ljava/lang/String;)V",
    );

    write_cross_layer_taint_flows_db(&[crit, high, medium], tmp.path()).expect("writer");

    let conn = rusqlite::Connection::open(tmp.path()).expect("re-open");
    let rows: Vec<(String, String)> = conn
        .prepare("SELECT severity, js_module FROM cross_layer_taint_critical")
        .expect("prepare")
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .expect("query")
        .map(|r| r.expect("row"))
        .collect();

    assert_eq!(rows.len(), 2, "Critical + High surface; Medium drops");
    assert_eq!(rows[0].0, "Critical");
    assert_eq!(rows[0].1, "Crypto");
    assert_eq!(rows[1].0, "High");
    assert_eq!(rows[1].1, "Storage");
}

#[test]
fn cross_layer_writer_coexists_with_other_db_writes() {
    // The new writer must not interfere with the legacy writers when run
    // in sequence on the same audit DB — the documented orchestration
    // shape per `mcp/mod.rs` is `write_findings_db_with_run` →
    // `write_taint_flows_db` → `write_cross_layer_taint_flows_db`.
    let tmp = tempfile::NamedTempFile::new().expect("tempfile");
    let composite = composite_finding(
        "Crypto",
        "encrypt",
        TaintSink::RuntimeExec,
        Severity::Critical,
        95,
        "Lcom/example/CryptoModule;",
        "encrypt(Ljava/lang/String;)V",
    );
    let unrelated = Finding::new("MANIFEST_EXPORTED", Layer::Apk, Severity::Low, "exported activity");

    write_findings_db(&[composite.clone(), unrelated.clone()], tmp.path())
        .expect("write_findings_db");
    let n = write_cross_layer_taint_flows_db(&[composite, unrelated], tmp.path())
        .expect("write_cross_layer_taint_flows_db");
    assert_eq!(n, 1);

    let conn = rusqlite::Connection::open(tmp.path()).expect("re-open");
    let findings_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM findings", [], |r| r.get(0))
        .expect("findings count");
    assert_eq!(findings_count, 2, "both findings landed in `findings` via legacy writer");

    let composite_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM cross_layer_taint_flows", [], |r| r.get(0))
        .expect("composite count");
    assert_eq!(composite_count, 1, "only the composite landed in `cross_layer_taint_flows`");
}
