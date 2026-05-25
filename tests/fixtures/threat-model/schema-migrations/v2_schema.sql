-- v2 schema fixture for the v2 → v3 migration test.
--
-- Hand-copied from `droidsaw/src/commands/mod.rs::write_findings_db` as it
-- existed AFTER the v2 (threat-model-foundations) migration ran but
-- BEFORE the v3 (credentials-view-extension) migration ships. The
-- integration test `tests/db_v2_to_v3_migration.rs` opens an in-memory
-- DB, applies this DDL + seeds `schema_meta` with rev=2, runs
-- `migrate_findings_schema_to_current` (which advances to v3), and
-- confirms the credentials view's projection now exposes
-- `detector`/`raw`/`verified` columns.
--
-- This file is the migration ratchet: any change to the v2 column set
-- here means "v2 was different from what we shipped" and forces the
-- migration code to handle the older shape too. Treat it as immutable
-- once the v3 migration ships.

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
    resolution                  TEXT
);

-- v2 credentials view — rowid/severity/confidence/detail/extra only.
-- v3 will DROP + CREATE this view to add detector/raw/verified
-- projection columns.
CREATE VIEW IF NOT EXISTS credentials AS
    SELECT rowid, severity, confidence, detail, extra
    FROM findings WHERE source = 'trufflehog';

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

INSERT INTO schema_meta (schema_rev, applied_at) VALUES (2, '2026-05-03T00:00:00Z');
