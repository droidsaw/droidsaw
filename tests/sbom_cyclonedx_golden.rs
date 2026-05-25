//! Golden fixture: deterministic CycloneDX 1.5 JSON for a synthesized
//! APK with a known SDK set (Firebase Analytics + Stripe + stub native
//! lib). Ratchets the structural shape so future drift trips the test.
//!
//! Two non-deterministic fields are normalized to placeholders before
//! comparison:
//!
//! - `metadata.timestamp` (current wall clock)
//! - `serialNumber` (derived from `apk.path`; tempfile path varies)
//!
//! Both keys are still ASSERTED PRESENT — the normalization replaces the
//! value, not the key, so a regression that drops them trips the test.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;

use cyclonedx_bom::prelude::*;
use cyclonedx_bom::validation::Validate;
use droidsaw::commands::sbom;
use droidsaw::context::CrossLayerContext;
use serde_json::{json, Value};
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

/// Build a minimal synthetic APK with a known SDK + license set.
fn build_synthetic_apk(test_tag: &str, entries: &[(&str, &[u8])]) -> PathBuf {
    let pid = std::process::id();
    let path = std::env::temp_dir().join(format!("sbom-cdx-{pid}-{test_tag}.apk"));
    let file = std::fs::File::create(&path).expect("create tempfile");
    let mut zw = ZipWriter::new(file);
    let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for (name, payload) in entries {
        zw.start_file(*name, opts).expect("start entry");
        zw.write_all(payload).expect("write payload");
    }
    zw.finish().expect("finalize zip");
    path
}

/// Recursively replace `metadata.timestamp` and `serialNumber` with
/// fixed placeholders so the comparison is stable across runs.
fn normalize(v: &Value) -> Value {
    match v {
        Value::Object(obj) => {
            let mut out = serde_json::Map::new();
            for (k, val) in obj {
                let normalized = if k == "timestamp" && val.is_string() {
                    json!("__NORMALIZED_TIMESTAMP__")
                } else if k == "serialNumber" && val.is_string() {
                    json!("urn:uuid:00000000-0000-4000-8000-000000000000")
                } else {
                    normalize(val)
                };
                out.insert(k.clone(), normalized);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(normalize).collect()),
        _ => v.clone(),
    }
}

/// Drop the `_meta`, `_statement`, and `_openvex` extension keys and
/// return what's left for strict CycloneDX validation. The producer
/// (`sbom()`) hashes exactly this subset to populate the in-toto
/// Statement's subject digest; the same stripping is what a consumer
/// does to re-derive the digest.
fn strict_cyclonedx_bytes(envelope: &Value) -> Vec<u8> {
    let mut object = envelope.as_object().expect("object at top").clone();
    object.remove("_meta");
    object.remove("_statement");
    object.remove("_openvex");
    serde_json::to_vec(&Value::Object(object)).expect("re-serialize")
}

#[test]
fn synthetic_firebase_stripe_native_cyclonedx_shape_holds() {
    let path = build_synthetic_apk(
        "firebase-stripe-native",
        &[
            // Firebase Analytics + version
            (
                "META-INF/com.google.firebase_firebase-analytics.version",
                b"21.5.0",
            ),
            // Stripe + version
            (
                "META-INF/com.stripe_stripe-android.version",
                b"20.34.0",
            ),
            // Stub native lib (also matches SDK rule libhermes.so)
            ("lib/arm64-v8a/libhermes.so", &[0u8; 32]),
            // SPDX-License-Identifier license file
            (
                "META-INF/LICENSE.txt",
                b"SPDX-License-Identifier: Apache-2.0\nCopyright stub.\n",
            ),
            ("AndroidManifest.xml", b""),
        ],
    );

    let ctx = CrossLayerContext::parse_with_splits(&path, false, None)
        .expect("parse synthetic APK");
    let envelope = sbom(&ctx).expect("sbom emit");

    // 1) Top-level shape — required CycloneDX 1.5 keys plus the
    //    droidsaw extension keys (_meta + _statement).
    let top = envelope.as_object().expect("object");
    for required in [
        "bomFormat", "specVersion", "serialNumber", "version", "metadata",
        "components", "_meta", "_statement",
    ] {
        assert!(top.contains_key(required), "missing top-level key: {required}");
    }
    assert_eq!(top.get("bomFormat").and_then(Value::as_str), Some("CycloneDX"));
    assert_eq!(top.get("specVersion").and_then(Value::as_str), Some("1.5"));
    assert_eq!(top.get("version").and_then(Value::as_u64), Some(1));

    // 2) metadata.tools shape (CycloneDX 1.5 uses tools.components[])
    //    AND metadata.lifecycles tagging the BOM as post-build (added in
    //    1.5; 1.6 standardizes the same key; honest tag for a downstream
    //    binary analyzer reconstructing the BOM from shipped bytes).
    let metadata = top.get("metadata").and_then(Value::as_object).expect("metadata");
    let lifecycles = metadata
        .get("lifecycles")
        .and_then(Value::as_array)
        .expect("metadata.lifecycles populated");
    assert!(
        lifecycles.iter().any(|l| {
            l.get("phase").and_then(Value::as_str) == Some("post-build")
        }),
        "metadata.lifecycles must contain phase=post-build: {lifecycles:?}",
    );
    let tools = metadata.get("tools").and_then(Value::as_object).expect("tools");
    let tool_components = tools.get("components").and_then(Value::as_array).expect("tools.components");
    assert!(
        tool_components.iter().any(|c| {
            c.get("name").and_then(Value::as_str) == Some("droidsaw")
        }),
        "droidsaw tool entry missing from metadata.tools.components",
    );

    // 3) metadata.licenses populated from the SPDX-License-Identifier
    //    header in META-INF/LICENSE.txt.
    let metadata_licenses = metadata
        .get("licenses")
        .and_then(Value::as_array)
        .expect("metadata.licenses populated from SPDX header");
    assert!(
        metadata_licenses.iter().any(|l| {
            l.get("license").and_then(|x| x.get("id")).and_then(Value::as_str) == Some("Apache-2.0")
        }),
        "Apache-2.0 license missing: {metadata_licenses:?}",
    );

    // 4) components — every entry carries type, name, purl, bom-ref.
    //    Every component with hashes also carries an `omniborId` property
    //    of shape `gitoid:blob:sha256:<64-hex>`.
    let components = top.get("components").and_then(Value::as_array).expect("components array");
    assert!(!components.is_empty(), "components must not be empty");

    let mut name_to_purl: BTreeMap<String, String> = BTreeMap::new();
    for c in components {
        let obj = c.as_object().expect("component object");
        for required in ["type", "name", "purl", "bom-ref"] {
            assert!(obj.contains_key(required), "component missing {required}: {c:?}");
        }
        assert_eq!(obj.get("type").and_then(Value::as_str), Some("library"));
        let name = obj.get("name").and_then(Value::as_str).unwrap_or("").to_string();
        let purl = obj.get("purl").and_then(Value::as_str).unwrap_or("").to_string();
        assert!(!name.is_empty(), "component name empty");
        assert!(!purl.is_empty(), "component purl empty");
        name_to_purl.insert(name.clone(), purl);

        // Gitoid invariant: any component with hashes[] must also carry
        // omniborId in properties[]. Both come from the same bytes; if
        // we have one we should have the other.
        let has_hashes = obj.get("hashes").and_then(Value::as_array).is_some_and(|a| !a.is_empty());
        if has_hashes {
            let props = obj.get("properties").and_then(Value::as_array).expect("properties[]");
            let omnibor = props.iter().find_map(|p| {
                let po = p.as_object()?;
                if po.get("name").and_then(Value::as_str) == Some("omniborId") {
                    po.get("value").and_then(Value::as_str)
                } else {
                    None
                }
            }).unwrap_or_else(|| panic!("component {name:?} has hashes but no omniborId in properties: {obj:?}"));
            assert!(
                omnibor.starts_with("gitoid:blob:sha256:"),
                "omniborId must start with `gitoid:blob:sha256:`; got {omnibor:?}",
            );
            assert_eq!(
                omnibor.strip_prefix("gitoid:blob:sha256:").map(str::len),
                Some(64),
                "omniborId hex must be 64 chars; got {omnibor:?}",
            );
        }
    }

    // 5) Specific expected purls.
    assert_eq!(
        name_to_purl.get("Firebase Analytics").map(String::as_str),
        Some("pkg:maven/com.google.firebase/firebase-analytics@21.5.0"),
    );
    assert_eq!(
        name_to_purl.get("Stripe").map(String::as_str),
        Some("pkg:maven/com.stripe/stripe-android@20.34.0"),
    );
    assert!(
        name_to_purl.contains_key("React Native (Hermes)"),
        "SDK marker for libhermes.so must surface: {name_to_purl:?}",
    );
    assert!(
        name_to_purl.contains_key("libhermes.so"),
        "Raw native_libs entry must surface alongside SDK marker: {name_to_purl:?}",
    );

    // 6) Strict CycloneDX 1.5 validation: re-parse + validate.
    let bytes = strict_cyclonedx_bytes(&envelope);
    let bom = Bom::parse_from_json_v1_5(bytes.as_slice())
        .expect("strict CycloneDX subset must parse");
    let result = bom.validate_version(SpecVersion::V1_5);
    assert!(
        result.passed(),
        "cyclonedx-bom rejected our output: {result:?}",
    );

    // 7) _meta.heuristic_detections retains COUNT-only summary fields;
    //    the LISTS now live as first-class entries in components[]
    //    (filter by component.properties[].name == "droidsaw:source"
    //    to extract per-source subsets).
    let meta = top.get("_meta").and_then(Value::as_object).expect("_meta");
    let heuristics = meta
        .get("heuristic_detections")
        .and_then(Value::as_object)
        .expect("heuristic_detections");
    assert!(heuristics.contains_key("npm_from_hermes_strings_count"));
    assert!(heuristics.contains_key("maven_class_prefix_count"));

    // 7b) Partial-visibility disclosure — BOM-level metadata flags
    //     attest that the inventory is best-effort reverse-engineered.
    let metadata = top.get("metadata").and_then(Value::as_object).expect("metadata");
    let props = metadata
        .get("properties")
        .and_then(Value::as_array)
        .expect("metadata.properties");
    let prop_names: Vec<&str> = props
        .iter()
        .filter_map(|p| p.get("name").and_then(Value::as_str))
        .collect();
    assert!(prop_names.contains(&"droidsaw:sbom-completeness"));
    assert!(prop_names.contains(&"droidsaw:extraction-method"));
    assert!(prop_names.contains(&"droidsaw:source-availability"));
    let subject = metadata
        .get("component")
        .and_then(Value::as_object)
        .expect("metadata.component");
    assert_eq!(subject.get("type").and_then(Value::as_str), Some("application"));
    assert!(
        subject
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("")
            .contains("reconstructed"),
        "subject description should disclose reconstruction methodology",
    );

    // 8) Normalization smoke: confirm timestamp + serialNumber present
    //    before normalization (regression guard for accidental drop).
    let normalized = normalize(&envelope);
    let n_top = normalized.as_object().unwrap();
    assert_eq!(
        n_top.get("serialNumber").and_then(Value::as_str),
        Some("urn:uuid:00000000-0000-4000-8000-000000000000"),
    );
    assert_eq!(
        n_top.get("metadata")
            .and_then(|m| m.get("timestamp"))
            .and_then(Value::as_str),
        Some("__NORMALIZED_TIMESTAMP__"),
    );

    // 9) in-toto Statement carrying SLSA-Provenance v1.0 predicate.
    //    Subject digest matches the SHA-256 of the strict-CycloneDX
    //    subset (envelope minus _meta and _statement), so a consumer
    //    can re-derive and verify. Unsigned — not a DSSE Attestation.
    let statement = top.get("_statement").and_then(Value::as_object).expect("_statement");
    assert_eq!(
        statement.get("_type").and_then(Value::as_str),
        Some("https://in-toto.io/Statement/v1"),
    );
    assert_eq!(
        statement.get("predicateType").and_then(Value::as_str),
        Some("https://slsa.dev/provenance/v1"),
    );
    assert!(
        statement.get("payloadType").is_none(),
        "v1 emits bare Statement, not DSSE-wrapped Attestation",
    );
    let subject = statement.get("subject").and_then(Value::as_array).expect("subject array");
    assert_eq!(subject.len(), 1);
    let subject_digest = subject
        .first()
        .and_then(|s| s.get("digest"))
        .and_then(|d| d.get("sha256"))
        .and_then(Value::as_str)
        .expect("subject[0].digest.sha256 present");

    // Re-compute the subject digest from the envelope minus the droidsaw
    // extensions and assert it matches the Statement's claim. This is
    // exactly what a consumer would do to verify the Statement against
    // the BOM bytes they received.
    let strict_subset_bytes = strict_cyclonedx_bytes(&envelope);
    let computed = sha256_hex_of(&strict_subset_bytes);
    assert_eq!(
        subject_digest, computed,
        "Statement subject digest must match SHA-256 of strict-CycloneDX subset",
    );

    // Provenance predicate populated from APK + droidsaw runtime state.
    let pred = statement.get("predicate").and_then(Value::as_object).expect("predicate");
    let builder_id = pred
        .get("runDetails")
        .and_then(|r| r.get("builder"))
        .and_then(|b| b.get("id"))
        .and_then(Value::as_str)
        .expect("builder.id present");
    assert_eq!(builder_id, "https://droidsaw.com/builder/sbom@v1");
    let input_digest = pred
        .get("buildDefinition")
        .and_then(|b| b.get("externalParameters"))
        .and_then(|e| e.get("input"))
        .and_then(|i| i.get("digest"))
        .and_then(|d| d.get("sha256"))
        .and_then(Value::as_str)
        .expect("externalParameters.input.digest.sha256 present");
    assert_eq!(input_digest.len(), 64, "APK SHA-256 must be 64 hex chars");

    let _ = std::fs::remove_file(&path);
}

/// SHA-256 helper for the Statement-subject re-derivation. Mirrors the
/// production `sha256_hex` shape (lowercase hex) so byte-equality holds.
fn sha256_hex_of(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(bytes);
    let d = h.finalize();
    let mut out = String::with_capacity(64);
    for byte in d {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}
