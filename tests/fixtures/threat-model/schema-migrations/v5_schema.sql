-- v5 schema fixture for the v5 → v6 migration test.
--
-- Hand-copied from `droidsaw/src/commands/export.rs::WRITE_FINDINGS_DB_SCHEMA`
-- as it existed AFTER the v5 (taint-offset-wiring) migration ran but
-- BEFORE the v6 (cross-layer-taint composite) migration ships. The
-- integration test `tests/db_v5_to_v6_migration.rs` opens an in-memory
-- DB, applies this DDL + seeds `schema_meta` with rev=5, runs
-- `migrate_findings_schema_to_current` (which advances to v6), and
-- confirms the new `cross_layer_taint_flows` table + FTS5 + indexes +
-- view exist while every v1–v5 row is byte-identical post-migration.
--
-- This file is the migration ratchet: any change to the v5 column set
-- here means "v5 was different from what we shipped" and forces the
-- migration code to handle the older shape too. Treat it as immutable
-- once the v6 migration ships.

CREATE TABLE IF NOT EXISTS findings (
    rowid                       INTEGER PRIMARY KEY,
    severity                    TEXT NOT NULL,
    layer                       TEXT NOT NULL,
    id_tag                      TEXT NOT NULL,
    gauge_class                 TEXT NOT NULL DEFAULT 'Semantic',
    source                      TEXT NOT NULL DEFAULT 'manifest',
    confidence                  TEXT NOT NULL DEFAULT 'unverified',
    dismiss_reason              TEXT,
    detail                      TEXT NOT NULL,
    cwe                         INTEGER,
    extra                       TEXT,
    adversary_profile_relevance TEXT NOT NULL DEFAULT '[]',
    completeness                TEXT NOT NULL DEFAULT 'present',
    source_api                  TEXT,
    source_api_args             TEXT,
    resolution                  TEXT,
    run_id                      TEXT,
    mode                        TEXT,
    signature_hash              TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS findings_signature_hash_uniq
    ON findings(signature_hash) WHERE signature_hash IS NOT NULL;

CREATE VIRTUAL TABLE IF NOT EXISTS findings_fts
    USING fts5(detail, id_tag, source, content=findings, content_rowid=rowid, tokenize='porter unicode61');

-- v5 credentials view (post-v3 reshape).
CREATE VIEW IF NOT EXISTS credentials AS
    SELECT rowid, severity, confidence, detail,
           json_extract(extra, '$.detector') AS detector,
           json_extract(extra, '$.raw')      AS raw,
           json_extract(extra, '$.verified') AS verified,
           extra
    FROM findings WHERE source = 'trufflehog';

CREATE TABLE IF NOT EXISTS xrefs (
    rowid         INTEGER PRIMARY KEY,
    layer         TEXT NOT NULL,
    string_value  TEXT NOT NULL,
    function_id   INTEGER,
    function_name TEXT
);
CREATE VIRTUAL TABLE IF NOT EXISTS xrefs_fts
    USING fts5(string_value, function_name, content=xrefs, content_rowid=rowid, tokenize='porter unicode61');

-- v5 taint_flows (includes source_offset / sink_offset columns added at v5).
CREATE TABLE IF NOT EXISTS taint_flows (
    rowid          INTEGER PRIMARY KEY,
    layer          TEXT NOT NULL,
    func_id        INTEGER NOT NULL,
    source_type    TEXT NOT NULL,
    sink_type      TEXT NOT NULL,
    severity       TEXT NOT NULL,
    cwe            INTEGER,
    source_offset  INTEGER,
    sink_offset    INTEGER
);
CREATE VIRTUAL TABLE IF NOT EXISTS taint_flows_fts
    USING fts5(source_type, sink_type, content=taint_flows, content_rowid=rowid, tokenize='porter unicode61');

CREATE VIEW IF NOT EXISTS semgrep_hits AS
    SELECT rowid, severity, id_tag, detail,
           json_extract(extra, '$.class_name') AS class_name,
           json_extract(extra, '$.check_id')   AS check_id,
           json_extract(extra, '$.message')    AS message
    FROM findings WHERE source = 'semgrep';

CREATE TABLE IF NOT EXISTS finding_xrefs (
    rowid         INTEGER PRIMARY KEY,
    finding_rowid INTEGER NOT NULL,
    layer         TEXT NOT NULL,
    string_value  TEXT NOT NULL,
    function_name TEXT NOT NULL
);
CREATE VIRTUAL TABLE IF NOT EXISTS finding_xrefs_fts
    USING fts5(string_value, function_name, content=finding_xrefs, content_rowid=rowid, tokenize='porter unicode61');

CREATE TABLE IF NOT EXISTS third_parties (
    rowid               INTEGER PRIMARY KEY,
    identity            TEXT NOT NULL,
    version             TEXT,
    first_seen_location TEXT,
    jurisdictions       TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS acquisition_metadata (
    rowid              INTEGER PRIMARY KEY CHECK (rowid = 1),
    source_kind        TEXT NOT NULL DEFAULT 'unknown',
    operator           TEXT,
    authority_ref      TEXT,
    acquired_at        TEXT,
    pre_analysis_hash  TEXT
);

CREATE TABLE IF NOT EXISTS declared_claims (
    rowid      INTEGER PRIMARY KEY,
    source     TEXT NOT NULL,
    category   TEXT NOT NULL,
    declared   TEXT NOT NULL,
    hash       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS schema_meta (
    schema_rev INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

INSERT INTO schema_meta (schema_rev, applied_at) VALUES (5, '2026-05-15T00:00:00Z');
