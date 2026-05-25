//! Bundle-aware YARA scanning over Hermes bytecode (HBC) bundles.
//!
//! ## Background
//!
//! Hermes bundles concatenate the string-table block inline at a fixed
//! offset, so a raw-byte YARA scan of `assets/index.android.bundle` sees
//! adjacent string-table entries as one byte stream. A regex anchored on
//! a credential prefix (`sk-`, `key-`, `bot`, etc.) trips whenever string
//! entry `N` ends with the prefix and entry `N+1` starts with the
//! continuation — a cross-string-table-boundary substring concat that is
//! not a real credential.
//!
//! Exodus's `assets/index.android.bundle` (43 MB Hermes bundle) produced
//! 8 cross-boundary credential FPs (OpenAI `sk-`, Telegram bot token,
//! Mailgun `key-`); every Hermes bundle in the corpus inherits the same
//! FP class.
//!
//! ## Acceptance gates exercised here
//!
//! 1. **Negative — cross-boundary FP suppressed.** Pattern `"AABo"`
//!    appears in the raw HBC byte stream at the boundary between
//!    string-table entries `[4]="AAAAAAAA"` and `[5]="Bon-jour : "` of
//!    the v94 fixture, but in no individual string. Without the guard the raw-byte
//!    scan flags it; with the guard the per-string scan does not.
//! 2. **Positive — real-credential-in-single-string preserved.** Pattern
//!    `"Bon-jour"` appears whole inside string-table entry `[5]`. With the guard
//!    must still flag it as a per-string match.
//! 3. **Target naming convention.** Per-string matches surface as
//!    `hermes-string:<asset-path>:<index>` so downstream consumers can
//!    attribute to the originating bundle entry. Raw-byte matches against
//!    the same asset are filtered out.

use std::io::Write;
use std::path::PathBuf;

use serde_json::Value;
use tempfile::TempDir;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

use droidsaw::commands;
use droidsaw::context::CrossLayerContext;

/// Path to the v94 Hermes sample bundled by `droidsaw-bench`. Has 34
/// well-formed string-table entries; the cross-boundary candidate
/// `"AABo"` (string `[4]` last two bytes + string `[5]` first two bytes)
/// is the deterministic FP we expect to suppress.
fn v94_sample_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("worktree has parent")
        .join("droidsaw-bench/vendor/py-src/hermes-dec/tests/version-94/sample.hbc")
}

/// YARA rule source covering both gates. `boundary_fp` is the without the guard
/// false-positive signature; `single_string_real` is the in-string
/// signature that must continue to match.
const TEST_RULES: &str = r#"
rule boundary_fp {
    meta:
        category = "credential"
        severity = "info"
    strings:
        $a = "AABo"
    condition:
        $a
}

rule single_string_real {
    meta:
        category = "credential"
        severity = "info"
    strings:
        $a = "Bon-jour"
    condition:
        $a
}
"#;

/// Build a minimal APK on disk with `assets/index.android.bundle` set to
/// the v94 sample.hbc contents. Returns (temp dir holding the APK,
/// absolute path to the APK file). The temp dir is dropped by the
/// caller; cargo-test cleanup deletes the file.
fn synthesize_rn_apk_with_v94_bundle() -> (TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let apk_path = dir.path().join("rn-app.apk");

    let hbc_bytes = std::fs::read(v94_sample_path()).expect("v94 sample.hbc readable");
    assert_eq!(
        &hbc_bytes[0..4],
        &[0xc6u8, 0x1f, 0xbc, 0x03],
        "v94 sample must begin with HERMES magic"
    );

    let file = std::fs::File::create(&apk_path).expect("create apk");
    let mut zip = ZipWriter::new(file);
    let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);

    // Minimal `resources.arsc` — 12 zero bytes match the
    // `apk_matrix::minimal_valid` shape used by sibling tests
    // (e.g. `droidsaw-apk/tests/packed_asset_fp.rs`).
    zip.start_file("resources.arsc", opts)
        .expect("start resources.arsc");
    zip.write_all(&[0u8; 12]).expect("write resources.arsc");

    // Minimal AndroidManifest.xml — 8-byte AXML header so `Apk::parse`
    // stashes raw bytes; we don't decode the manifest in this test.
    zip.start_file("AndroidManifest.xml", opts)
        .expect("start manifest");
    zip.write_all(&[0x03, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00])
        .expect("write manifest");

    // The Hermes bundle under the canonical RN asset path. `Apk::parse`
    // recognizes `assets/index.android.bundle` + HERMES magic and stashes
    // it into `apk.hbc`; the raw-byte asset scan also runs on the same
    // entry — that's the path under test.
    zip.start_file("assets/index.android.bundle", opts)
        .expect("start bundle");
    zip.write_all(&hbc_bytes).expect("write bundle");

    zip.finish().expect("zip finish");
    (dir, apk_path)
}

/// Path under which the synthesized corrupt-HBC asset lives. Chosen
/// deliberately to NOT match `is_canonical_rn_bundle` or
/// `is_react_native_bundle_extension` (in `droidsaw-apk/src/apk.rs`)
/// — neither `.bundle` nor `.hbc` suffix and not the canonical RN
/// path — so `Apk::parse` does NOT stash the bytes into `apk.hbc`.
/// That lets `CrossLayerContext::parse` succeed even though the body
/// would fail `HbcFile::parse`, while `collect_hbc_asset_paths` still
/// picks it up via the unconditional 4-byte HERMES magic check on every
/// asset.
const CORRUPT_HBC_ASSET_PATH: &str = "assets/secrets-cache.dat";

/// Build an APK with a non-canonical asset that carries HERMES magic
/// followed by a corrupt body. The asset path is chosen so apk-side
/// stashing does NOT route it through `apk.hbc` (and hence avoids
/// `HbcFile::parse` at context-load time), but `collect_hbc_asset_paths`
/// in the top binary still picks it up by magic. That puts the corrupt
/// body on the H2 fallback path inside `scan_hbc_per_string`.
///
/// Body shape:
/// - Bytes 0..4: HERMES magic `c6 1f bc 03` (matches `HERMES_MAGIC_4`).
/// - Bytes 4..132: zero-padded so the asset clears the hermes parser's
///   ≥128-byte minimum size check (reaches the post-header validation).
/// - Embedded `"AABo"` signature so the raw-byte fallback scan has
///   something to match on (the `boundary_fp` test rule).
/// - Body declares an impossibly-large `string_count` at the canonical
///   header offset, forcing `HbcFile::parse` to fail at structural
///   validation rather than at the size gate.
fn synthesize_apk_with_corrupt_hbc() -> (TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let apk_path = dir.path().join("rn-app-corrupt.apk");

    // 256-byte buffer: comfortably above the parser's 128-byte minimum
    // header size, large enough that the structural validation runs.
    let mut hbc_bytes: Vec<u8> = vec![0u8; 256];
    // HERMES magic at the front. `collect_hbc_asset_paths` checks the
    // first 4 bytes only; `HbcFile::parse` validates further.
    hbc_bytes[0..4].copy_from_slice(&[0xc6, 0x1f, 0xbc, 0x03]);
    // Sentinel high `string_count` at a likely header offset. The
    // exact offset doesn't have to be precise — once the parser hits
    // ANY structural inconsistency on a hostile body, it returns Err
    // (verified by the v94 fuzz corpus 780.8M-input run). The
    // 0xFFFFFFFF marker just makes the failure deterministic across
    // hermes-parser versions.
    hbc_bytes[16..20].copy_from_slice(&[0xff, 0xff, 0xff, 0xff]);
    // Embed the boundary_fp signature so the fallback raw scan has
    // bytes to match on. Position is past the magic + offsets;
    // doesn't matter where exactly in the body.
    hbc_bytes[200..204].copy_from_slice(b"AABo");

    let file = std::fs::File::create(&apk_path).expect("create apk");
    let mut zip = ZipWriter::new(file);
    let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);

    zip.start_file("resources.arsc", opts)
        .expect("start resources.arsc");
    zip.write_all(&[0u8; 12]).expect("write resources.arsc");

    zip.start_file("AndroidManifest.xml", opts)
        .expect("start manifest");
    zip.write_all(&[0x03, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00])
        .expect("write manifest");

    // Non-canonical asset path: NOT `.bundle` / `.hbc`, NOT
    // `index.android.bundle`. Apk-side magic-check at parse time will
    // skip this entry (no `apk.hbc` stash), so `CrossLayerContext::parse`
    // succeeds. `collect_hbc_asset_paths` in the top binary still
    // surfaces it (asset/* with HERMES_MAGIC_4 head), routing it to
    // `scan_hbc_per_string` where the corrupt body trips the H2
    // fallback path.
    zip.start_file(CORRUPT_HBC_ASSET_PATH, opts)
        .expect("start corrupt asset");
    zip.write_all(&hbc_bytes).expect("write corrupt asset");

    zip.finish().expect("zip finish");
    (dir, apk_path)
}

/// Run `commands::yara` with `TEST_RULES` against the synthesized APK
/// and return the parsed JSON. Asserts shape contract (matches array,
/// _meta object). Test helper — keeps the per-test boilerplate to one
/// line at each call site.
fn run_yara(apk_path: &std::path::Path) -> Value {
    let ctx = CrossLayerContext::parse(apk_path, None).expect("parse synth apk");
    commands::yara(&ctx, Some(TEST_RULES), None, "all", None).expect("yara command")
}

/// Collect every `target` field from the matches array.
fn match_targets(out: &Value) -> Vec<String> {
    out["matches"]
        .as_array()
        .expect("matches array")
        .iter()
        .filter_map(|m| m["target"].as_str().map(str::to_string))
        .collect()
}

/// Collect every `(rule, target)` pair from the matches array.
fn match_pairs(out: &Value) -> Vec<(String, String)> {
    out["matches"]
        .as_array()
        .expect("matches array")
        .iter()
        .filter_map(|m| {
            let r = m["rule"].as_str()?;
            let t = m["target"].as_str()?;
            Some((r.to_string(), t.to_string()))
        })
        .collect()
}

#[test]
fn cross_boundary_fp_suppressed() {
    // Acceptance gate 1 (negative): `boundary_fp` must NOT fire against
    // any HBC bundle entry with the guard. The without the guard raw-byte scan would
    // surface `asset:assets/index.android.bundle` as a target; the fix
    // drops that and routes through per-string entries instead. The
    // boundary substring `"AABo"` lives across the string-table boundary
    // — it must not appear in any individual `hermes-string:...:N`
    // entry's bytes.
    let (_tmp, apk_path) = synthesize_rn_apk_with_v94_bundle();
    let out = run_yara(&apk_path);
    let pairs = match_pairs(&out);

    let boundary_hits: Vec<_> = pairs
        .iter()
        .filter(|(rule, _)| rule == "boundary_fp")
        .collect();
    assert!(
        boundary_hits.is_empty(),
        "boundary_fp must not fire with the guard (cross-boundary FP); got {:?}",
        boundary_hits
    );
}

#[test]
fn real_in_single_string_preserved() {
    // Acceptance gate 2 (positive): `single_string_real` MUST still
    // fire — it matches `"Bon-jour"`, a substring that lives entirely
    // inside string-table entry [5] (`"Bon-jour : "`). With the guard the
    // per-string scan still produces a match; the target name is the
    // bundle-aware shape (`hermes-string:<path>:<index>`) rather than
    // the raw-byte `asset:` shape.
    let (_tmp, apk_path) = synthesize_rn_apk_with_v94_bundle();
    let out = run_yara(&apk_path);
    let pairs = match_pairs(&out);

    let real_hits: Vec<_> = pairs
        .iter()
        .filter(|(rule, _)| rule == "single_string_real")
        .collect();
    assert!(
        !real_hits.is_empty(),
        "single_string_real must still fire with the guard (real-credential-in-single-string); got {:?}",
        pairs
    );
    // Every real hit must come from a per-string target — the raw-byte
    // `asset:` target on the HBC entry is filtered out.
    for (_rule, target) in &real_hits {
        assert!(
            target.starts_with("hermes-string:assets/index.android.bundle:"),
            "real hit must be attributed per-string; got target={target:?}"
        );
    }
}

#[test]
fn raw_asset_target_filtered_from_hbc_bundle() {
    // Companion contract: no match in the result set should carry
    // `target = "asset:assets/index.android.bundle"` — that target shape
    // is the without the guard raw-byte signature for the HBC bundle, which we
    // explicitly drop in favor of per-string entries. This guards
    // against a regression where the filter step is silently dropped.
    let (_tmp, apk_path) = synthesize_rn_apk_with_v94_bundle();
    let out = run_yara(&apk_path);
    let targets = match_targets(&out);

    let raw_asset_hits: Vec<_> = targets
        .iter()
        .filter(|t| t.as_str() == "asset:assets/index.android.bundle")
        .collect();
    assert!(
        raw_asset_hits.is_empty(),
        "raw-byte asset target on HBC bundle must be filtered with the guard; got {:?}",
        raw_asset_hits
    );
}

#[test]
fn raw_byte_scan_would_flag_boundary_fp_negative_control() {
    // Negative control proving the test methodology is sound: scanning
    // the raw HBC bundle bytes with the same rule set DOES surface the
    // `boundary_fp` match. This is the without the guard behavior we are
    // suppressing — if this assertion ever stops holding, either the
    // fixture's byte layout changed (cross-boundary candidate moved) or
    // the upstream `scan_bytes` semantics changed, and the suppression
    // tests above need re-validation.
    use droidsaw_apk::yara_scan::{compile_rules_str, scan_bytes};

    let rules = compile_rules_str(&[("test", TEST_RULES)]).expect("compile rules");
    let raw = std::fs::read(v94_sample_path()).expect("read v94 sample");
    let raw_matches = scan_bytes(&rules, "asset:assets/index.android.bundle", &raw);

    let rule_ids: Vec<&str> = raw_matches.iter().map(|m| m.rule.as_str()).collect();
    assert!(
        rule_ids.contains(&"boundary_fp"),
        "raw-byte scan must surface boundary_fp without the guard (negative control); got {:?}",
        rule_ids
    );
    assert!(
        rule_ids.contains(&"single_string_real"),
        "raw-byte scan also surfaces single_string_real without the guard; got {:?}",
        rule_ids
    );
}

#[test]
fn target_filter_assets_includes_hermes_string_namespace() {
    // The `--target assets` filter widens to include both `asset:` and
    // `hermes-string:` namespaces with the guard, so per-string matches under
    // an HBC bundle remain visible when callers scope by the assets
    // facet. Without this widening, the bundle-aware fix would silently
    // hide every match from `--target assets` users.
    let (_tmp, apk_path) = synthesize_rn_apk_with_v94_bundle();
    let ctx = CrossLayerContext::parse(&apk_path, None).expect("parse");
    let out = commands::yara(&ctx, Some(TEST_RULES), None, "assets", None).expect("yara assets");
    let pairs = match_pairs(&out);

    // The positive rule must survive the `--target assets` filter.
    assert!(
        pairs.iter().any(|(rule, _)| rule == "single_string_real"),
        "single_string_real must survive --target assets filter; got {:?}",
        pairs
    );
}

// ───────────────────── H2: parse-failure fallback tag ────────────────────

#[test]
fn corrupt_hbc_falls_back_with_distinguishable_tag() {
    // Acceptance gate: when the asset has HERMES magic but
    // `HbcFile::parse` fails, the raw-byte fallback DOES scan the body
    // (preserving without the guard detection contract), but the matches are
    // tagged `hermes-fallback-raw:<path>` — NOT `asset:<path>` — so
    // downstream consumers (provenance gates, write_credentials_db)
    // can identify and downgrade them.
    //
    // The fallback re-introduces the cross-string-boundary FP class for
    // that one asset; the distinguishable tag is what lets a future
    // suppression layer surface or downgrade these without unwinding the
    // bundle-aware fix for the parse-success path.
    let (_tmp, apk_path) = synthesize_apk_with_corrupt_hbc();
    let out = run_yara(&apk_path);
    let pairs = match_pairs(&out);

    // The corrupt body embeds `"AABo"` so `boundary_fp` must fire on the
    // fallback raw-byte scan. Without this match, we'd be testing nothing
    // — the test would silently pass when the fallback was broken.
    let boundary_hits: Vec<_> = pairs
        .iter()
        .filter(|(rule, _)| rule == "boundary_fp")
        .collect();
    assert!(
        !boundary_hits.is_empty(),
        "boundary_fp must fire via parse-failure fallback (raw-byte scan of corrupt body); got pairs={:?}",
        pairs
    );

    // Every hit on the corrupt asset must carry the new fallback tag.
    // No `asset:<corrupt-asset>` allowed (apk's raw-byte scan is filtered
    // upstream by `is_hbc_asset_match`); no `hermes-string:<corrupt-asset>:N`
    // allowed (the parser failed, so the per-string loop never ran).
    for (rule, target) in &boundary_hits {
        assert!(
            target.starts_with("hermes-fallback-raw:"),
            "fallback hit must be tagged `hermes-fallback-raw:` (rule={:?}, target={:?})",
            rule,
            target,
        );
        assert!(
            target.contains(CORRUPT_HBC_ASSET_PATH),
            "fallback target must name the asset path {} (rule={:?}, target={:?})",
            CORRUPT_HBC_ASSET_PATH,
            rule,
            target,
        );
    }

    // No `asset:<corrupt-asset>` entries should appear — the apk-side raw-byte
    // scan was filtered by `is_hbc_asset_match`, and the fallback uses
    // the new tag instead.
    let raw_asset_target = format!("asset:{CORRUPT_HBC_ASSET_PATH}");
    for (_rule, target) in &pairs {
        assert!(
            *target != raw_asset_target,
            "raw-byte `asset:` target on HBC asset must not appear post-H2; got pairs={:?}",
            pairs
        );
    }
}

#[test]
fn corrupt_hbc_fallback_survives_target_assets_filter() {
    // Companion contract: `--target assets` must surface the
    // `hermes-fallback-raw:` tag (the H2 fallback is part of the assets
    // facet, just like `asset:` and `hermes-string:`). Without this
    // widening, downstream consumers using the assets facet would
    // silently miss every fallback-tagged match.
    let (_tmp, apk_path) = synthesize_apk_with_corrupt_hbc();
    let ctx = CrossLayerContext::parse(&apk_path, None).expect("parse");
    let out = commands::yara(&ctx, Some(TEST_RULES), None, "assets", None).expect("yara assets");
    let pairs = match_pairs(&out);

    let fallback_hits: Vec<_> = pairs
        .iter()
        .filter(|(_, t)| t.starts_with("hermes-fallback-raw:"))
        .collect();
    assert!(
        !fallback_hits.is_empty(),
        "hermes-fallback-raw target must survive --target assets filter; got pairs={:?}",
        pairs
    );
}
