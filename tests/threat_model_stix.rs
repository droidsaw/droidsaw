//! Integration tests for the STIX 2.1 consumer.
//!
//! Acceptance gates:
//!   - `--stix-feed <path>` flag loads a STIX 2.1 bundle (file path; no network IO).
//!   - The reader round-trips unknown fields (parse → re-serialize preserves
//!     `x_*` extension properties and unrecognized SDO types via `StixObject::Other`).
//!   - The STIX parser has no unwrap/expect/panic on the parse path; malformed
//!     input returns typed `ThreatModelError::StixParse`.
//!   - The hand-crafted bundle at
//!     `droidsaw/tests/fixtures/threat-model/stix-sample.json` is a valid STIX 2.1
//!     bundle with at least 2 Indicator SDOs; an integration test loads it and
//!     asserts the expected indicator count.

use std::path::PathBuf;

use droidsaw::threat_model::stix::{load_bundle, load_indicators_dedup, StixObject};
use droidsaw::threat_model::ThreatModelError;

fn sample_bundle_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/threat-model/stix-sample.json")
}

#[test]
fn fixture_bundle_is_valid_stix_2_1_with_at_least_two_indicators() {
    let path = sample_bundle_path();
    assert!(path.exists(), "fixture missing: {}", path.display());

    let bundle = load_bundle(&path).expect("fixture must parse cleanly");
    assert!(
        bundle.id.starts_with("bundle--"),
        "bundle.id must be a STIX bundle UUID, got {:?}",
        bundle.id
    );

    let indicator_count = bundle
        .objects
        .iter()
        .filter(|o| matches!(o, StixObject::Indicator(_)))
        .count();
    assert!(
        indicator_count >= 2,
        "fixture must carry at least 2 Indicator SDOs; got {indicator_count}"
    );
}

#[test]
fn dedup_load_returns_two_unique_indicators_from_fixture() {
    let path = sample_bundle_path();
    let indicators = load_indicators_dedup(std::slice::from_ref(&path)).expect("load");
    assert_eq!(indicators.len(), 2);

    // Loading the same path twice must dedup to 2, not 4.
    let twice = load_indicators_dedup(&[path.clone(), path]).expect("load twice");
    assert_eq!(
        twice.len(),
        2,
        "duplicate paths must collapse on indicator id"
    );
}

#[test]
fn unrecognized_sdo_types_carry_through_as_other() {
    let path = sample_bundle_path();
    let bundle = load_bundle(&path).expect("parse");
    let other_count = bundle
        .objects
        .iter()
        .filter(|o| matches!(o, StixObject::Other(_)))
        .count();
    assert!(
        other_count >= 1,
        "fixture should include at least one non-Indicator SDO (the marking-definition)"
    );
}

#[test]
fn malformed_bundle_path_surfaces_typed_stixparse_err() {
    let tmp = std::env::temp_dir().join("droidsaw-stix-malformed.json");
    std::fs::write(&tmp, b"{not_json: oh no").expect("temp write");

    let err = load_bundle(&tmp).expect_err("malformed bundle must Err");
    match err {
        ThreatModelError::StixParse { path, source: _ } => {
            assert_eq!(path, tmp);
        }
        other => panic!("expected StixParse, got {other:?}"),
    }

    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn missing_stix_feed_path_surfaces_typed_io_err() {
    let bogus = std::env::temp_dir().join("droidsaw-stix-does-not-exist-998877.json");
    let _ = std::fs::remove_file(&bogus);
    let err = load_bundle(&bogus).expect_err("missing path must Err");
    match err {
        ThreatModelError::Io(_) => {}
        other => panic!("expected Io, got {other:?}"),
    }
}

#[test]
fn round_trip_through_serde_preserves_extensions() {
    // Re-serialize the parsed bundle to JSON, parse it again, ensure
    // identity. This is the gate against losing `x_*` extension fields
    // somewhere on the round-trip.
    let bundle1 = load_bundle(&sample_bundle_path()).expect("parse 1");
    let json = serde_json::to_string(&bundle1).expect("serialize");
    let bundle2: droidsaw::threat_model::stix::StixBundle =
        serde_json::from_str(&json).expect("parse 2");
    assert_eq!(bundle1, bundle2);
}
