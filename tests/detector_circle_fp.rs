//! Integration tests for the trufflehog Circle detector FP suppressor.
//!
//! Acceptance gates:
//!
//! 1. Exodus Wallet's audit with the guard emits zero **Critical** Circle
//!    findings on the 9 known FP shapes (4 EIP-55 addresses + 3 DER
//!    signature prefixes plus 2 close-edge fixtures here that exercise
//!    the regex boundary).
//! 2. A synthetic real-Circle-key fixture (with `LIVE_API_KEY:` /
//!    `TEST_API_KEY:` prefix) DOES still flag at Critical.
//! 3. `Verified=true` Circle hits stay Critical regardless of shape —
//!    active-verification confirmation outranks any shape heuristic.
//!
//! Each test feeds a one-line trufflehog NDJSON document through
//! `write_credentials_db` and asserts the resulting row's `severity` /
//! `id_tag` / `extra.fp_shape` projection.

use droidsaw::commands::write_credentials_db;
use droidsaw_common::{Finding, Layer, Severity};

/// Feed `ndjson` into a freshly-bootstrapped audit DB and return the
/// connection. Each test gets its own tempfile so the rows don't collide.
fn ingest(ndjson: &str) -> (tempfile::NamedTempFile, rusqlite::Connection) {
    let tmp = tempfile::NamedTempFile::new().expect("tempfile");
    // Bootstrap the DB to v3-shape via a normal write_findings_db call
    // (the migration is invoked there).
    droidsaw::commands::write_findings_db(
        &[Finding::new("BOOTSTRAP", Layer::Apk, Severity::Low, "bootstrap")],
        tmp.path(),
    )
    .expect("bootstrap write");
    write_credentials_db(ndjson, tmp.path()).expect("write_credentials_db");
    let conn = rusqlite::Connection::open(tmp.path()).expect("reopen");
    (tmp, conn)
}

fn trufflehog_line(detector: &str, raw: &str, verified: bool) -> String {
    serde_json::json!({
        "DetectorName": detector,
        "Raw": raw,
        "Verified": verified,
    })
    .to_string()
}

/// Read back the (severity, id_tag, fp_shape_extra) tuple for the most
/// recent trufflehog finding (excluding the BOOTSTRAP row).
fn read_back(conn: &rusqlite::Connection) -> (String, String, Option<String>) {
    conn.query_row(
        "SELECT severity, id_tag, json_extract(extra, '$.fp_shape')
         FROM findings
         WHERE source = 'trufflehog'
         ORDER BY rowid DESC LIMIT 1",
        [],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?)),
    )
    .expect("read back row")
}

// ── Documented EIP-55 Ethereum address FPs (from §13f) ────────────────

/// All 4 documented EIP-55 mixed-case Ethereum addresses MUST classify
/// as `ETH_ADDRESS` and downgrade Critical → Info.
#[test]
fn documented_eip55_addresses_downgrade_to_info() {
    let documented = [
        "515669d308f887Fd83a471C7764F5d084886D34D",
        "E5CAeF4Af8780E59Df925470b050Fb23C43CA68C",
        "9D86b1B2554ec410ecCFfBf111A6994910111340",
        "504cDe95dBC5d90d09B802F43B371971adbEcf79",
    ];
    for raw in documented {
        let ndjson = trufflehog_line("Circle", raw, false);
        let (_tmp, conn) = ingest(&ndjson);
        let (severity, id_tag, fp_shape) = read_back(&conn);
        assert_eq!(severity, "Info", "EIP-55 raw {raw} should downgrade to Info");
        assert_eq!(id_tag, "CREDENTIAL_CIRCLE_FP_ETH_ADDRESS");
        assert_eq!(fp_shape.as_deref(), Some("ETH_ADDRESS"));
    }
}

// ── Documented DER ECDSA signature prefix FPs (from §13f) ─────────────

#[test]
fn documented_der_signatures_downgrade_to_info() {
    let documented = [
        "3045022100d2e5f6c19461ccab51618430816711",
        "3044022027356aa12903409a3881cfce99c38b09",
        "3045022100fad45d5ed82b06577fc79b368cfe9b",
    ];
    for raw in documented {
        let ndjson = trufflehog_line("Circle", raw, false);
        let (_tmp, conn) = ingest(&ndjson);
        let (severity, id_tag, fp_shape) = read_back(&conn);
        assert_eq!(severity, "Info", "DER raw {raw} should downgrade to Info");
        assert_eq!(id_tag, "CREDENTIAL_CIRCLE_FP_DER_ECDSA_SIGNATURE");
        assert_eq!(fp_shape.as_deref(), Some("DER_ECDSA_SIGNATURE"));
    }
}

// ── CircleCI detector variant (case-insensitive matching) ─────────────

/// Trufflehog emits both `Circle` and `CircleCI` for the same upstream
/// detector (the regex is in `pkg/detectors/circleci/v1/circleci.go`).
/// The suppressor folds both into one match.
#[test]
fn circleci_variant_also_downgrades() {
    let ndjson = trufflehog_line(
        "CircleCI",
        "515669d308f887Fd83a471C7764F5d084886D34D",
        false,
    );
    let (_tmp, conn) = ingest(&ndjson);
    let (severity, id_tag, fp_shape) = read_back(&conn);
    assert_eq!(severity, "Info");
    assert_eq!(id_tag, "CREDENTIAL_CIRCLECI_FP_ETH_ADDRESS");
    assert_eq!(fp_shape.as_deref(), Some("ETH_ADDRESS"));
}

// ── Real Circle key fixtures stay Critical ────────────────────────────

/// A `LIVE_API_KEY:`-prefixed Circle Pay/CCTP API key cannot match the
/// 40-char hex shape gate (the colons + ALL_CAPS prefix break the regex
/// anchor) — it stays Critical so analysts see the credential.
#[test]
fn real_live_circle_key_stays_critical() {
    let ndjson = trufflehog_line(
        "Circle",
        "LIVE_API_KEY:abcdef1234567890:ABCDEF1234567890",
        false,
    );
    let (_tmp, conn) = ingest(&ndjson);
    let (severity, id_tag, fp_shape) = read_back(&conn);
    assert_eq!(severity, "Critical", "real LIVE_API_KEY must stay Critical");
    assert_eq!(id_tag, "CREDENTIAL_CIRCLE");
    assert_eq!(fp_shape, None, "no fp_shape tag on real-key path");
}

#[test]
fn real_test_circle_key_stays_critical() {
    let ndjson = trufflehog_line(
        "Circle",
        "TEST_API_KEY:7e54-ef21-aa11:9f8b3c2d1e4a5b6c7d8e",
        false,
    );
    let (_tmp, conn) = ingest(&ndjson);
    let (severity, id_tag, _fp_shape) = read_back(&conn);
    assert_eq!(severity, "Critical");
    assert_eq!(id_tag, "CREDENTIAL_CIRCLE");
}

// ── Verified=true bypasses suppressor ─────────────────────────────────

/// If trufflehog actively verified a Circle credential against the
/// upstream API, the shape doesn't matter — keep Critical.
#[test]
fn verified_circle_hit_stays_critical_even_when_shape_matches() {
    let ndjson = trufflehog_line(
        "Circle",
        "515669d308f887Fd83a471C7764F5d084886D34D",
        true, // <-- verified
    );
    let (_tmp, conn) = ingest(&ndjson);
    let (severity, id_tag, fp_shape) = read_back(&conn);
    assert_eq!(
        severity, "Critical",
        "verified=true must outrank shape heuristic"
    );
    assert_eq!(id_tag, "CREDENTIAL_CIRCLE");
    assert_eq!(fp_shape, None);
}

// ── Non-circle detectors are not affected ─────────────────────────────

#[test]
fn non_circle_detectors_unaffected_by_shape() {
    // A `PrivateKey` detector hit on a 40-hex string MUST stay Critical
    // — the suppressor is detector-local to Circle/CircleCI.
    let ndjson = trufflehog_line(
        "PrivateKey",
        "515669d308f887Fd83a471C7764F5d084886D34D",
        false,
    );
    let (_tmp, conn) = ingest(&ndjson);
    let (severity, id_tag, fp_shape) = read_back(&conn);
    assert_eq!(severity, "Critical");
    assert_eq!(id_tag, "CREDENTIAL_PRIVATEKEY");
    assert_eq!(fp_shape, None);
}

// ── Boundary / edge-case shapes ───────────────────────────────────────

#[test]
fn pure_lowercase_40_hex_stays_critical() {
    // Pure-lowercase 40-hex doesn't match the EIP-55 case-mix gate.
    // It also doesn't have the `LIVE_API_KEY:` prefix shape, so we
    // can't rule it out as a real (atypically-formatted) credential —
    // keep Critical.
    let ndjson = trufflehog_line(
        "Circle",
        "515669d308f887fd83a471c7764f5d084886d34d",
        false,
    );
    let (_tmp, conn) = ingest(&ndjson);
    let (severity, _id_tag, fp_shape) = read_back(&conn);
    assert_eq!(severity, "Critical");
    assert_eq!(fp_shape, None);
}

#[test]
fn der_with_unsupported_length_stays_critical() {
    // `30(46)` is not in the documented FP shape set; we don't
    // generalize beyond what's been observed.
    let ndjson = trufflehog_line(
        "Circle",
        "3046022100d2e5f6c19461ccab51618430816711",
        false,
    );
    let (_tmp, conn) = ingest(&ndjson);
    let (severity, _id_tag, fp_shape) = read_back(&conn);
    assert_eq!(severity, "Critical");
    assert_eq!(fp_shape, None);
}

// ── Multi-line NDJSON (mixed FP + real key) ────────────────────────────

/// The Exodus-shape audit replay: 9 FPs and 1 real key in the same NDJSON.
/// Expected: 9 Info-level rows tagged with fp_shape, 1 Critical row.
#[test]
fn multi_line_ndjson_partitions_correctly() {
    let lines: Vec<String> = vec![
        // 4 EIP-55 addresses (Shape A from §13f)
        trufflehog_line("Circle", "515669d308f887Fd83a471C7764F5d084886D34D", false),
        trufflehog_line("Circle", "E5CAeF4Af8780E59Df925470b050Fb23C43CA68C", false),
        trufflehog_line("Circle", "9D86b1B2554ec410ecCFfBf111A6994910111340", false),
        trufflehog_line("Circle", "504cDe95dBC5d90d09B802F43B371971adbEcf79", false),
        // 3 DER signature prefixes (Shape B from §13f)
        trufflehog_line("Circle", "3045022100d2e5f6c19461ccab51618430816711", false),
        trufflehog_line("Circle", "3044022027356aa12903409a3881cfce99c38b09", false),
        trufflehog_line("Circle", "3045022100fad45d5ed82b06577fc79b368cfe9b", false),
        // 2 close-edge fixtures (one EIP-55 with 0x prefix, one CircleCI variant)
        trufflehog_line("Circle", "0xE5CAeF4Af8780E59Df925470b050Fb23C43CA68C", false),
        trufflehog_line("CircleCI", "504cDe95dBC5d90d09B802F43B371971adbEcf79", false),
        // 1 real Circle key (must stay Critical)
        trufflehog_line(
            "Circle",
            "LIVE_API_KEY:abcdef1234567890:ABCDEF1234567890",
            false,
        ),
    ];
    let ndjson = lines.join("\n");
    let (_tmp, conn) = ingest(&ndjson);

    let critical_circle: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM findings
             WHERE source = 'trufflehog'
               AND severity = 'Critical'
               AND id_tag LIKE 'CREDENTIAL_CIRCLE%'
               AND id_tag NOT LIKE '%_FP_%'",
            [],
            |r| r.get(0),
        )
        .expect("count Critical Circle");
    assert_eq!(
        critical_circle, 1,
        "exactly 1 Critical Circle finding (the real LIVE_API_KEY)"
    );

    let info_fp_circle: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM findings
             WHERE source = 'trufflehog'
               AND severity = 'Info'
               AND id_tag LIKE 'CREDENTIAL_CIRCLE%FP_%'",
            [],
            |r| r.get(0),
        )
        .expect("count Info FP rows");
    assert_eq!(info_fp_circle, 9, "9 Info-level FP downgrades expected");
}
