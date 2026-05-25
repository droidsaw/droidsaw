//! Reproducibility fixture for the unsigned-evidence envelope producer.
//!
//! Acceptance gate: two runs of the envelope producer on the same v2
//! findings DB must yield byte-identical canonical NDJSON and the same
//! `finding_set_hash`.
//!
//! The fixture sidesteps a full APK audit (which would couple this gate to
//! parser determinism, file-system entropy, and downstream-detector
//! invariants) and instead synthesizes a v2 DB with a fixed set of findings
//! covering enough column shapes to exercise the canonicalizer:
//!   - Multiple severity / layer / id_tag combinations to exercise the
//!     stable-sort key.
//!   - At least one row with a non-trivial `extra` JSON object so the
//!     nested-key sort runs.
//!   - At least one row with `inconclusive:<reason>` so the
//!     completeness-summary path runs.
//!
//! The expected hash is recorded at
//! `tests/fixtures/threat-model/envelope-reproducibility/expected_hash.txt`
//! — the byte-identity ratchet. Bumping it requires a justification in the
//! commit body.

use std::path::PathBuf;

use droidsaw::commands::{migrate_findings_schema_to_current, FINDINGS_SCHEMA_REV};
use droidsaw::threat_model::envelope::produce_unsigned_envelope;
use droidsaw_common::threat_model::{AcquisitionMetadata, AcquisitionSource};

fn synth_db() -> rusqlite::Connection {
    // We mirror the v1 schema (so the migrator runs the v1→v2 ALTER) and
    // immediately migrate. The DB contents end up at v2 with the columns
    // populated by both v1-shaped INSERTs and v2-shaped UPDATEs.
    let mut conn = rusqlite::Connection::open_in_memory().expect("open in-memory");
    conn.execute_batch(
        "CREATE TABLE findings (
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
        );",
    )
    .expect("v1 schema");

    // Five rows with deliberately-shuffled insertion order — the canonical
    // sort must stabilize them on `(severity, layer, id_tag, rowid)`.
    let inserts = [
        ("Critical", "Hbc", "TM_CONST_03", "third row sample", Some(r#"{"z":"last","a":"first","m":"middle"}"#)),
        ("High",     "Apk", "TM_CONST_01", "first row sample", None),
        ("Medium",   "Apk", "TM_CONST_05", "fifth row sample", Some(r#"{"k":"v"}"#)),
        ("Critical", "Apk", "TM_CONST_02", "second row sample", None),
        ("High",     "Hbc", "TM_CONST_04", "fourth row sample", None),
    ];
    for (severity, layer, id_tag, detail, extra) in inserts {
        conn.execute(
            "INSERT INTO findings (severity, layer, id_tag, detail, extra) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![severity, layer, id_tag, detail, extra],
        )
        .expect("insert v1 row");
    }

    migrate_findings_schema_to_current(&mut conn).expect("v2 migration");

    // Tag two of the rows with non-default v2 columns to exercise the
    // canonicalizer's `inconclusive:<reason>` parse + the JSON-column round-trip.
    conn.execute(
        "UPDATE findings SET completeness = 'inconclusive:packed' WHERE id_tag = 'TM_CONST_03'",
        [],
    )
    .expect("update v2 column");
    conn.execute(
        "UPDATE findings SET adversary_profile_relevance = '[\"stalkerware_suspected\"]', \
                              source_api = 'Landroid/location/LocationManager;->getLastKnownLocation' \
         WHERE id_tag = 'TM_CONST_01'",
        [],
    )
    .expect("update v2 column");

    conn
}

fn expected_hash_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/threat-model/envelope-reproducibility/expected_hash.txt")
}

fn fixed_acquisition() -> AcquisitionMetadata {
    AcquisitionMetadata {
        source_kind: AcquisitionSource::AdbPull,
        operator: Some("alice".to_string()),
        authority_ref: Some("CASE-42".to_string()),
        // Deterministic timestamp — no system-clock leakage into the hash
        // gauge. (The envelope's hash is over the `findings.ndjson` bytes,
        // not over the acquisition struct, so this serves as documentation
        // of the test fixture rather than as a hash input — but we pin it
        // anyway to make the future-Self comparison trivial.)
        acquired_at: Some("2026-05-03T00:00:00Z".parse().expect("RFC-3339")),
        pre_analysis_hash: Some("deadbeef".to_string()),
    }
}

#[test]
fn reproducibility_two_runs_byte_identical() {
    let db1 = synth_db();
    let db2 = synth_db();
    let acq = fixed_acquisition();

    let env1 = produce_unsigned_envelope(&db1, &acq, "1.0.0").expect("run 1");
    let env2 = produce_unsigned_envelope(&db2, &acq, "1.0.0").expect("run 2");

    assert_eq!(env1.findings_ndjson, env2.findings_ndjson);
    assert_eq!(env1.finding_set_hash, env2.finding_set_hash);
    assert_eq!(env1.finding_count, env2.finding_count);
    assert_eq!(env1.finding_count, 5);
}

#[test]
fn reproducibility_against_recorded_hash() {
    let path = expected_hash_path();
    let db = synth_db();
    let env =
        produce_unsigned_envelope(&db, &fixed_acquisition(), "1.0.0").expect("produce envelope");

    if !path.exists() {
        // First run: record. Skips the assertion so a developer setting
        // up the fixture can run `cargo test`, see the file appear, and
        // commit it as the ratchet. CI runs after the file lands.
        std::fs::write(&path, &env.finding_set_hash).expect("record golden");
        eprintln!(
            "recorded golden envelope hash to {}: {}",
            path.display(),
            env.finding_set_hash
        );
        return;
    }

    let expected = std::fs::read_to_string(&path).expect("read golden");
    let expected = expected.trim();
    assert_eq!(
        env.finding_set_hash, expected,
        "envelope hash drifted from golden — if intentional, update {} and explain in the commit body",
        path.display()
    );
}

#[test]
fn migrator_landed_rows_at_v2() {
    let db = synth_db();
    let rev: i64 = db
        .query_row("SELECT MAX(schema_rev) FROM schema_meta", [], |r| r.get(0))
        .expect("schema_meta queryable");
    assert_eq!(rev, FINDINGS_SCHEMA_REV);
}
