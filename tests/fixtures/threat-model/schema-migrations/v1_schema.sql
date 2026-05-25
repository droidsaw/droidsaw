-- v1 schema fixture for threat-model migration test.
--
-- Hand-copied from `droidsaw/src/commands/mod.rs::write_findings_db` as it
-- existed pre-2026-05-03 (commit just before the threat-model-foundations
-- T1 stream lands its v2 migration). The integration test
-- `tests/threat_model_schema_migration.rs` opens an in-memory DB, applies
-- this DDL, inserts a v1-shaped sample row, runs the v2 migration, and
-- confirms the row remains readable + the new columns return their
-- defaults.
--
-- This file is the migration ratchet: any change to the v1 column set
-- here means "v1 was different from what we shipped" and forces the
-- migration code to handle the older shape too. Treat it as immutable
-- once the v2 migration ships.

CREATE TABLE IF NOT EXISTS findings (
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

CREATE TABLE IF NOT EXISTS xrefs (
    rowid         INTEGER PRIMARY KEY,
    layer         TEXT NOT NULL,
    string_value  TEXT NOT NULL,
    function_id   INTEGER,
    function_name TEXT
);

CREATE TABLE IF NOT EXISTS taint_flows (
    rowid        INTEGER PRIMARY KEY,
    layer        TEXT NOT NULL,
    func_id      INTEGER NOT NULL,
    source_type  TEXT NOT NULL,
    sink_type    TEXT NOT NULL,
    severity     TEXT NOT NULL,
    cwe          INTEGER
);

CREATE TABLE IF NOT EXISTS finding_xrefs (
    rowid         INTEGER PRIMARY KEY,
    finding_rowid INTEGER NOT NULL,
    layer         TEXT NOT NULL,
    string_value  TEXT NOT NULL,
    function_name TEXT NOT NULL
);
