//! Env-gated CycloneDX 1.5 spec-validation sweep for `droidsaw sbom`.
//!
//! For every `.apk` (or `.aab` / `.xapk`) under
//! `$DROIDSAW_SBOM_CYCLONEDX_CORPUS`, the harness:
//!   1. parses the file via `CrossLayerContext::parse_with_splits`,
//!   2. calls `droidsaw::commands::sbom(ctx)` to produce the envelope JSON,
//!   3. strips the `_meta` envelope key (non-CycloneDX heuristic
//!      detections, intentionally outside the strict CycloneDX subset),
//!   4. re-parses the remaining JSON via
//!      `cyclonedx_bom::Bom::parse_from_json_v1_5`,
//!   5. asserts `bom.validate_version(SpecVersion::V1_5)` is `Passed`.
//!
//! Any rejection is a build break — fix the schema, don't suppress.
//!
//! Modeled on `droidsaw-dex/tests/corpus_byte_identity_fdroid_sweep.rs`
//! (template only — that harness answers DEX byte-identity in a different
//! crate). Same env-gate-+-graceful-skip shape so local CI without a
//! corpus stays green.
//!
//! # Env vars
//!
//! - `DROIDSAW_SBOM_CYCLONEDX_CORPUS` (required to run) — directory of
//!   APKs to sweep. Unset → test passes (skip).
//! - `DROIDSAW_SBOM_CYCLONEDX_SAMPLE_N` — cap on number of APKs. Useful
//!   for sanity runs before a full sweep.
//!
//! # Why no shard mode?
//!
//! The sbom emit + validate is ~1s per APK; on a 5,000-APK corpus that's
//! ~80 minutes single-process, vs ~5 minutes parallel. Shard support
//! can land in a follow-up if a corpus actually grows that large; for v1
//! the simple in-process iterator covers the F-Droid sample target
//! (10-20 APKs).

use std::path::{Path, PathBuf};

use cyclonedx_bom::prelude::*;
use cyclonedx_bom::validation::Validate;
use droidsaw::commands::sbom;
use droidsaw::context::CrossLayerContext;

const ENV_CORPUS: &str = "DROIDSAW_SBOM_CYCLONEDX_CORPUS";
const ENV_SAMPLE_N: &str = "DROIDSAW_SBOM_CYCLONEDX_SAMPLE_N";

fn corpus_dir() -> Option<PathBuf> {
    let raw = std::env::var_os(ENV_CORPUS)?;
    let p = PathBuf::from(raw);
    if p.is_dir() { Some(p) } else { None }
}

fn sample_cap() -> Option<usize> {
    std::env::var(ENV_SAMPLE_N).ok().and_then(|s| s.parse().ok())
}

/// Walk `dir` and return every file path whose extension is one of the
/// known APK-family extensions, in sorted order for reproducibility.
fn discover_apks(dir: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let walker = walkdir::WalkDir::new(dir).follow_links(false);
    for entry in walker.into_iter().filter_map(Result::ok) {
        if !entry.file_type().is_file() {
            continue;
        }
        let ext = entry
            .path()
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if matches!(ext.as_str(), "apk" | "aab" | "xapk") {
            out.push(entry.path().to_path_buf());
        }
    }
    out.sort();
    out
}

/// Strip the droidsaw extension keys (`_meta`, `_statement`,
/// `_openvex`) from the top-level object so what remains is the
/// strict-CycloneDX subset. Returns the serialized JSON bytes ready for
/// `Bom::parse_from_json_v1_5`, or `Err(reason)` when the envelope is
/// malformed — a corrupted envelope must attribute to the offending APK
/// in the manifest, not panic the whole harness.
fn strict_cyclonedx_bytes(envelope: &serde_json::Value) -> Result<Vec<u8>, String> {
    let object = envelope
        .as_object()
        .ok_or_else(|| "sbom envelope is not a JSON object at top level".to_string())?;
    let mut stripped = object.clone();
    stripped.remove("_meta");
    stripped.remove("_statement");
    stripped.remove("_openvex");
    serde_json::to_vec(&serde_json::Value::Object(stripped))
        .map_err(|e| format!("re-serialize CycloneDX subset: {e}"))
}

/// Validate one APK end-to-end. Returns `Ok(())` on a clean pass, or
/// `Err(reason)` with the failure shape for the manifest row.
fn validate_one(path: &Path) -> Result<(), String> {
    let ctx = CrossLayerContext::parse_with_splits(path, false, None)
        .map_err(|e| format!("parse: {e}"))?;
    let envelope = sbom(&ctx).map_err(|e| format!("sbom: {e}"))?;
    let bytes = strict_cyclonedx_bytes(&envelope)?;
    let bom = Bom::parse_from_json_v1_5(bytes.as_slice())
        .map_err(|e| format!("re-parse: {e}"))?;
    let result = bom.validate_version(SpecVersion::V1_5);
    if result.passed() {
        Ok(())
    } else {
        Err(format!("validate: {result:?}"))
    }
}

#[test]
fn corpus_sbom_cyclonedx_validate() {
    let Some(root) = corpus_dir() else {
        eprintln!(
            "SKIP corpus_sbom_cyclonedx_validate: set {ENV_CORPUS}=<dir> to enable; corpus absent on this dev box is the local-dev normal state",
        );
        return;
    };
    let cap = sample_cap();

    let apks = discover_apks(&root);
    let target_iter: Box<dyn Iterator<Item = &PathBuf>> = match cap {
        Some(n) => Box::new(apks.iter().take(n)),
        None => Box::new(apks.iter()),
    };

    let mut failures: Vec<(PathBuf, String)> = Vec::new();
    let mut pass_count: usize = 0;
    for path in target_iter {
        match validate_one(path) {
            Ok(()) => {
                pass_count = pass_count.saturating_add(1);
            }
            Err(reason) => {
                eprintln!("FAIL {}: {reason}", path.display());
                failures.push((path.clone(), reason));
            }
        }
    }

    eprintln!(
        "corpus_sbom_cyclonedx_validate: pass={pass_count} fail={}",
        failures.len(),
    );

    assert!(
        failures.is_empty(),
        "{} APKs failed CycloneDX 1.5 validation (first few): {:?}",
        failures.len(),
        failures.iter().take(5).collect::<Vec<_>>(),
    );
}
