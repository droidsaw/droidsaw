//! Integration tests for the trufflehog Honeycomb detector FP suppressor +
//! real-key anchor.
//!
//! Acceptance gates:
//!
//! 1. Exodus's audit with the guard emits zero **Critical** Honeycomb findings
//!    on the AOSP class-name shape (`HoneycombBitmapFactory`,
//!    `HoneycombCompat`, and the broader `Honeycomb[A-Z][A-Za-z0-9_$]*`
//!    Pascal-case identifier family).
//! 2. A synthetic real-Honeycomb-key fixture (32-lowercase-hex classic
//!    OR `hc[abc]i[ack]_<28-alphanum>` ingest key) DOES still flag at
//!    Critical — the row-1a blanket Low downgrade from sibling
//!    `detector-pattern-noise-calibration` (#5) is overridden by the
//!    real-key anchor.
//! 3. `Verified=true` Honeycomb hits stay Critical regardless of shape.
//!
//! Each test feeds a one-line trufflehog NDJSON document through
//! `write_credentials_db` and asserts the resulting row's `severity` /
//! `id_tag` / `extra.fp_shape` / `extra.anchor` projection.

use droidsaw::commands::write_credentials_db;
use droidsaw_common::{Finding, Layer, Severity};

/// Feed `ndjson` into a freshly-bootstrapped audit DB and return the
/// connection. Each test gets its own tempfile so the rows don't collide.
fn ingest(ndjson: &str) -> (tempfile::NamedTempFile, rusqlite::Connection) {
    let tmp = tempfile::NamedTempFile::new().expect("tempfile");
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

/// Read back the most recent trufflehog finding row's
/// (severity, id_tag, fp_shape, anchor) projection.
fn read_back(
    conn: &rusqlite::Connection,
) -> (String, String, Option<String>, Option<String>) {
    conn.query_row(
        "SELECT severity, id_tag,
                json_extract(extra, '$.fp_shape'),
                json_extract(extra, '$.anchor')
         FROM findings
         WHERE source = 'trufflehog'
         ORDER BY rowid DESC LIMIT 1",
        [],
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, Option<String>>(3)?,
            ))
        },
    )
    .expect("read back row")
}

// ── AOSP class-name FP shapes (the motivating Exodus finding) ────────

/// All documented AOSP-style Pascal-case `Honeycomb`-prefixed class
/// names MUST classify as `ANDROID_CLASS` and downgrade Critical → Info.
#[test]
fn documented_aosp_class_shapes_downgrade_to_info() {
    let documented = [
        "HoneycombBitmapFactory",       // the motivating Exodus FP
        "HoneycombCompat",              // AOSP support-v4 compat
        "HoneycombMR1NotificationHelper",
        "HoneycombGalleryActivity",
        "HoneycombV11Compat",
        "HoneycombFactory$Inner",       // inner-class identifier shape
    ];
    for raw in documented {
        let ndjson = trufflehog_line("Honeycomb", raw, false);
        let (_tmp, conn) = ingest(&ndjson);
        let (severity, id_tag, fp_shape, anchor) = read_back(&conn);
        assert_eq!(
            severity, "Info",
            "AOSP class-name raw {raw} should downgrade to Info"
        );
        assert_eq!(id_tag, "CREDENTIAL_HONEYCOMB_FP_ANDROID_CLASS");
        assert_eq!(fp_shape.as_deref(), Some("ANDROID_CLASS"));
        assert_eq!(anchor, None, "no anchor tag on FP-shape path");
    }
}

// ── Real Honeycomb keys are re-promoted to Critical ───────────────────

/// 32 lowercase hex chars = classic Honeycomb API key. Re-promoted to
/// Critical, overriding `#5`'s row-1a Low downgrade.
#[test]
fn real_classic_hex_key_re_promotes_to_critical() {
    let ndjson = trufflehog_line(
        "Honeycomb",
        "0123456789abcdef0123456789abcdef",
        false,
    );
    let (_tmp, conn) = ingest(&ndjson);
    let (severity, id_tag, fp_shape, anchor) = read_back(&conn);
    assert_eq!(
        severity, "Critical",
        "real classic-hex Honeycomb key must stay Critical"
    );
    assert_eq!(id_tag, "CREDENTIAL_HONEYCOMB");
    assert_eq!(fp_shape, None, "no fp_shape tag on real-key path");
    assert_eq!(anchor.as_deref(), Some("CLASSIC_HEX"));
}

/// Documented Honeycomb environment/ingest keys with `hc[abc]i[ack]_`
/// prefix re-promote to Critical for all 9 prefix combinations.
#[test]
fn real_ingest_key_re_promotes_to_critical() {
    let documented = [
        "hcaia_AbCdEfGhIjKlMnOpQrStUvWxYz01",
        "hcaic_AbCdEfGhIjKlMnOpQrStUvWxYz01",
        "hcaik_AbCdEfGhIjKlMnOpQrStUvWxYz01",
        "hcbia_AbCdEfGhIjKlMnOpQrStUvWxYz01",
        "hcbic_AbCdEfGhIjKlMnOpQrStUvWxYz01",
        "hcbik_AbCdEfGhIjKlMnOpQrStUvWxYz01",
        "hccia_AbCdEfGhIjKlMnOpQrStUvWxYz01",
        "hccic_AbCdEfGhIjKlMnOpQrStUvWxYz01",
        "hccik_AbCdEfGhIjKlMnOpQrStUvWxYz01",
    ];
    for raw in documented {
        let ndjson = trufflehog_line("Honeycomb", raw, false);
        let (_tmp, conn) = ingest(&ndjson);
        let (severity, id_tag, fp_shape, anchor) = read_back(&conn);
        assert_eq!(
            severity, "Critical",
            "ingest key {raw} must re-promote to Critical"
        );
        assert_eq!(id_tag, "CREDENTIAL_HONEYCOMB");
        assert_eq!(fp_shape, None);
        assert_eq!(anchor.as_deref(), Some("INGEST_KEY"));
    }
}

// ── Verified=true bypasses suppressor + anchor logic ──────────────────

/// If trufflehog actively verified a Honeycomb credential, neither shape
/// nor anchor matters — keep Critical.
#[test]
fn verified_honeycomb_hit_stays_critical_even_when_class_shape() {
    let ndjson = trufflehog_line(
        "Honeycomb",
        "HoneycombBitmapFactory",
        true, // <-- verified
    );
    let (_tmp, conn) = ingest(&ndjson);
    let (severity, id_tag, fp_shape, anchor) = read_back(&conn);
    assert_eq!(
        severity, "Critical",
        "verified=true must outrank the class-name FP heuristic"
    );
    assert_eq!(id_tag, "CREDENTIAL_HONEYCOMB");
    assert_eq!(fp_shape, None);
    assert_eq!(anchor, None);
}

// ── Honeycomb detector case-insensitive ───────────────────────────────

#[test]
fn honeycomb_detector_case_insensitive_match() {
    // Lowercase `honeycomb` detector still routed through the suppressor.
    let ndjson = trufflehog_line("honeycomb", "HoneycombBitmapFactory", false);
    let (_tmp, conn) = ingest(&ndjson);
    let (severity, id_tag, fp_shape, _anchor) = read_back(&conn);
    assert_eq!(severity, "Info");
    // id_tag uses uppercase detector-name canonicalization
    assert_eq!(id_tag, "CREDENTIAL_HONEYCOMB_FP_ANDROID_CLASS");
    assert_eq!(fp_shape.as_deref(), Some("ANDROID_CLASS"));
}

// ── Non-Honeycomb detectors are not affected ──────────────────────────

#[test]
fn non_honeycomb_detector_unaffected_by_shape() {
    // A `Slack` detector hit on a `Honeycomb`-prefixed string MUST stay
    // Critical — the suppressor is detector-local to Honeycomb. Pendo is
    // not in the `#5` low-severity list; survives at Critical.
    let ndjson = trufflehog_line("Pendo", "HoneycombBitmapFactory", false);
    let (_tmp, conn) = ingest(&ndjson);
    let (severity, id_tag, fp_shape, anchor) = read_back(&conn);
    assert_eq!(severity, "Critical");
    assert_eq!(id_tag, "CREDENTIAL_PENDO");
    assert_eq!(fp_shape, None);
    assert_eq!(anchor, None);
}

// ── Boundary / edge-case shapes ───────────────────────────────────────

/// A bare `Honeycomb` word (no Pascal-case suffix) doesn't match either
/// the class-name shape OR a real-key anchor. Falls through to `#5`'s
/// row-1a Low downgrade. The test pins the fall-through behavior to
/// detect regressions.
#[test]
fn bare_word_falls_through_to_row_1a_low() {
    let ndjson = trufflehog_line("Honeycomb", "Honeycomb", false);
    let (_tmp, conn) = ingest(&ndjson);
    let (severity, id_tag, fp_shape, anchor) = read_back(&conn);
    assert_eq!(
        severity, "Low",
        "bare `Honeycomb` falls through to #5 row-1a Low downgrade"
    );
    assert_eq!(id_tag, "CREDENTIAL_HONEYCOMB");
    assert_eq!(fp_shape, None);
    assert_eq!(anchor, None);
}

#[test]
fn pure_uppercase_hex_falls_through_to_row_1a_low() {
    // Honeycomb classic keys are documented as lowercase-only hex; pure
    // uppercase hex is more likely a SHA digest / test vector, so we
    // don't grant the real-key Critical re-promotion. Falls through to
    // `#5`'s row-1a Low downgrade rather than re-promoting.
    let raw = "0123456789ABCDEF0123456789ABCDEF";
    let ndjson = trufflehog_line("Honeycomb", raw, false);
    let (_tmp, conn) = ingest(&ndjson);
    let (severity, _id_tag, fp_shape, anchor) = read_back(&conn);
    assert_eq!(severity, "Low");
    assert_eq!(fp_shape, None);
    assert_eq!(anchor, None);
}

#[test]
fn class_name_with_punctuation_falls_through() {
    // `HoneycombFactory=foo` contains `=`; not a pure identifier.
    // Doesn't match the class-name FP gate. Falls through to row-1a Low.
    let ndjson = trufflehog_line("Honeycomb", "HoneycombFactory=foo", false);
    let (_tmp, conn) = ingest(&ndjson);
    let (severity, _id_tag, fp_shape, anchor) = read_back(&conn);
    assert_eq!(severity, "Low");
    assert_eq!(fp_shape, None);
    assert_eq!(anchor, None);
}

// ── Multi-line NDJSON (mixed FP + real key + bypass) ──────────────────

/// Replay an Exodus-shape audit: 6 AOSP class FPs + 5 real keys + 1
/// verified hit. Expected partitioning:
///   - 6 Info rows with `_FP_ANDROID_CLASS` tag
///   - 5 Critical rows with `extra.anchor` populated (real-key re-promotion)
///   - 1 Critical row from the verified-true bypass
#[test]
fn multi_line_ndjson_partitions_correctly() {
    let lines: Vec<String> = vec![
        // 6 AOSP class-name FPs
        trufflehog_line("Honeycomb", "HoneycombBitmapFactory", false),
        trufflehog_line("Honeycomb", "HoneycombCompat", false),
        trufflehog_line("Honeycomb", "HoneycombMR1NotificationHelper", false),
        trufflehog_line("Honeycomb", "HoneycombGalleryActivity", false),
        trufflehog_line("Honeycomb", "HoneycombV11Compat", false),
        trufflehog_line("Honeycomb", "HoneycombFactory$Inner", false),
        // 2 real classic-hex keys
        trufflehog_line("Honeycomb", "0123456789abcdef0123456789abcdef", false),
        trufflehog_line("Honeycomb", "deadbeefcafef00ddeadbeefcafef00d", false),
        // 3 real ingest keys
        trufflehog_line("Honeycomb", "hcaik_AbCdEfGhIjKlMnOpQrStUvWxYz01", false),
        trufflehog_line("Honeycomb", "hcbic_ZyXwVuTsRqPoNmLkJiHgFeDcBa98", false),
        trufflehog_line("Honeycomb", "hccia_0123456789abcdefghijklmnopqr", false),
        // 1 verified-true bypass
        trufflehog_line("Honeycomb", "any_shape_verified", true),
    ];
    let ndjson = lines.join("\n");
    let (_tmp, conn) = ingest(&ndjson);

    // Critical Honeycomb count: 5 real-key re-promotions + 1 verified = 6.
    // (The Critical-but-FP_*** id_tag pattern is ruled out via
    // `id_tag NOT LIKE %_FP_%`.)
    let critical_honeycomb: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM findings
             WHERE source = 'trufflehog'
               AND severity = 'Critical'
               AND id_tag LIKE 'CREDENTIAL_HONEYCOMB%'
               AND id_tag NOT LIKE '%_FP_%'",
            [],
            |r| r.get(0),
        )
        .expect("count Critical Honeycomb");
    assert_eq!(
        critical_honeycomb, 6,
        "expected 5 real-key re-promotions + 1 verified = 6 Critical"
    );

    // Info FP-shape count: 6 (class-name shape downgrades).
    let info_fp_honeycomb: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM findings
             WHERE source = 'trufflehog'
               AND severity = 'Info'
               AND id_tag LIKE 'CREDENTIAL_HONEYCOMB%FP_%'",
            [],
            |r| r.get(0),
        )
        .expect("count Info FP rows");
    assert_eq!(info_fp_honeycomb, 6, "6 Info-level FP downgrades expected");

    // Total Honeycomb rows: 6 + 5 + 1 = 12.
    let total_honeycomb: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM findings
             WHERE source = 'trufflehog'
               AND id_tag LIKE 'CREDENTIAL_HONEYCOMB%'",
            [],
            |r| r.get(0),
        )
        .expect("count total Honeycomb");
    assert_eq!(total_honeycomb, 12);
}

// ── Documented fixture-file replay ────────────────────────────────────

/// Drive the `documented_fps.ndjson` fixture file through
/// `write_credentials_db` and assert the count + shape projection.
#[test]
fn fixture_documented_fps_all_downgrade() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/detector-honeycomb-fp/documented_fps.ndjson");
    let ndjson = std::fs::read_to_string(&path).expect("read fixture");
    let (_tmp, conn) = ingest(&ndjson);

    let info_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM findings
             WHERE source = 'trufflehog'
               AND severity = 'Info'
               AND id_tag = 'CREDENTIAL_HONEYCOMB_FP_ANDROID_CLASS'",
            [],
            |r| r.get(0),
        )
        .expect("count");
    assert_eq!(info_count, 6, "all 6 fixture FPs downgrade to Info");

    let critical_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM findings
             WHERE source = 'trufflehog'
               AND severity = 'Critical'
               AND id_tag LIKE 'CREDENTIAL_HONEYCOMB%'",
            [],
            |r| r.get(0),
        )
        .expect("count");
    assert_eq!(critical_count, 0, "zero Critical Honeycomb on fixture FPs");
}

#[test]
fn fixture_real_keys_all_critical() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/detector-honeycomb-fp/real_honeycomb_keys.ndjson");
    let ndjson = std::fs::read_to_string(&path).expect("read fixture");
    let (_tmp, conn) = ingest(&ndjson);

    let critical_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM findings
             WHERE source = 'trufflehog'
               AND severity = 'Critical'
               AND id_tag = 'CREDENTIAL_HONEYCOMB'",
            [],
            |r| r.get(0),
        )
        .expect("count");
    assert_eq!(critical_count, 5, "all 5 real-key fixtures stay Critical");

    let low_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM findings
             WHERE source = 'trufflehog'
               AND severity = 'Low'
               AND id_tag = 'CREDENTIAL_HONEYCOMB'",
            [],
            |r| r.get(0),
        )
        .expect("count");
    assert_eq!(
        low_count, 0,
        "real-key fixtures must NOT fall through to row-1a Low"
    );
}
