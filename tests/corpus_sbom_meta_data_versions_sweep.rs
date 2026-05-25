//! SBOM Stream A — env-gated F-Droid corpus sweep for AndroidManifest
//! `<meta-data>` SDK version extraction.
//!
//! For every `.apk` (or `.aab` / `.xapk`) under
//! `$DROIDSAW_SBOM_META_DATA_VERSIONS_CORPUS`, the harness:
//!   1. parses the file via `CrossLayerContext::parse_with_splits`,
//!   2. extracts the resolved meta-data versions map (`apk.manifest_meta_data_versions`),
//!   3. cross-checks against `apk.meta_inf_versions` for any
//!      `group:artifact` that appears in both — flags divergence so
//!      ground-truth disagreement surfaces immediately,
//!   4. emits a TSV row per `(apk, group:artifact)` to
//!      `$DROIDSAW_SBOM_META_DATA_VERSIONS_TSV` (or `/tmp/<name>.tsv` by
//!      default) so the operator can grep the corpus output, pull the
//!      upstream `build.gradle` for any flagged APK, and confirm the
//!      extracted version against ground truth.
//!
//! TSV schema (header is row 0):
//!   `apk_basename`, `package`, `group_artifact`, `meta_data_version`,
//!   `meta_inf_version`, `agreement`, `cpe_template`
//!
//! `agreement` ∈ {`meta-only`, `meta-inf-only`, `agree`, `divergent`}:
//!   - `meta-only` — meta-data resolved a version; no META-INF marker
//!   - `meta-inf-only` — META-INF has a version; meta-data did not resolve
//!   - `agree` — both present and equal
//!   - `divergent` — both present and unequal (investigate!)
//!
//! # Env vars
//!
//! - `DROIDSAW_SBOM_META_DATA_VERSIONS_CORPUS` (required to run) —
//!   directory of APKs to sweep. Unset → test passes (skip).
//! - `DROIDSAW_SBOM_META_DATA_VERSIONS_SAMPLE_N` — cap on number of APKs.
//! - `DROIDSAW_SBOM_META_DATA_VERSIONS_TSV` — output path. Defaults to
//!   `/tmp/droidsaw-sbom-meta-data-versions.tsv`.
//!
//! # What this test asserts vs reports
//!
//! Asserts: parse + extraction does not panic across the corpus. A
//! `divergent` row is REPORTED in the TSV but does NOT fail the test —
//! divergence is signal for the operator to investigate (which side is
//! correct depends on the SDK's release convention), not an automatic
//! defect. Hard failures (panic, parse error, malformed extraction
//! output) DO fail the test.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use droidsaw::context::CrossLayerContext;

const ENV_CORPUS: &str = "DROIDSAW_SBOM_META_DATA_VERSIONS_CORPUS";
const ENV_SAMPLE_N: &str = "DROIDSAW_SBOM_META_DATA_VERSIONS_SAMPLE_N";
const ENV_TSV: &str = "DROIDSAW_SBOM_META_DATA_VERSIONS_TSV";
const DEFAULT_TSV: &str = "/tmp/droidsaw-sbom-meta-data-versions.tsv";

fn corpus_dir() -> Option<PathBuf> {
    let raw = std::env::var_os(ENV_CORPUS)?;
    let p = PathBuf::from(raw);
    if p.is_dir() { Some(p) } else { None }
}

fn sample_cap() -> Option<usize> {
    std::env::var(ENV_SAMPLE_N).ok().and_then(|s| s.parse().ok())
}

fn tsv_path() -> PathBuf {
    PathBuf::from(std::env::var_os(ENV_TSV).unwrap_or_else(|| DEFAULT_TSV.into()))
}

/// Walk `dir` for known APK-family extensions in sorted order.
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

/// Match a `group:artifact` key against the META-INF version map
/// (`META-INF/<group>_<artifact>.version` → version) and return the
/// version string if found. The map key is the full ZIP entry path, so
/// substring match on `<group>_<artifact>` is what aligns the two
/// surfaces.
fn meta_inf_lookup_for_group_artifact(
    group_artifact: &str,
    meta_inf: &BTreeMap<String, String>,
) -> Option<String> {
    let (group, artifact) = group_artifact.split_once(':')?;
    let probe = format!("{group}_{artifact}");
    meta_inf
        .iter()
        .find(|(k, _)| k.contains(&probe))
        .map(|(_, v)| v.clone())
}

#[derive(Debug)]
struct SweepRow {
    apk_basename: String,
    package: String,
    group_artifact: String,
    meta_data_version: String,
    meta_inf_version: String,
    agreement: &'static str,
    cpe_template: String,
}

fn sweep_one(path: &Path) -> Result<Vec<SweepRow>, String> {
    let ctx = CrossLayerContext::parse_with_splits(path, false, None)
        .map_err(|e| format!("parse: {e}"))?;
    let apk = ctx
        .apk
        .as_ref()
        .ok_or_else(|| "no apk in CrossLayerContext".to_string())?;
    let apk_basename = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("?")
        .to_owned();
    let package = apk
        .decode_manifest()
        .map(|m| m.package)
        .unwrap_or_default();

    // Build the union of group:artifact keys from both surfaces so a row
    // is emitted for "meta-data only" as well as "meta-inf only" entries.
    use std::collections::BTreeSet;
    let mut keys: BTreeSet<String> = BTreeSet::new();
    for ga in apk.manifest_meta_data_versions.keys() {
        keys.insert(ga.clone());
    }
    for (k, _) in &apk.meta_inf_versions {
        // Lift `META-INF/<group>_<artifact>.version` → `<group>:<artifact>`
        // for the union key set. Best-effort: rules without `_` separator
        // are skipped (Braintree-shaped).
        let Some(stripped) = k.strip_prefix("META-INF/") else {
            continue;
        };
        let stripped = stripped.trim_end_matches(".version");
        let Some((group, artifact)) = stripped.split_once('_') else {
            continue;
        };
        keys.insert(format!("{group}:{artifact}"));
    }

    let mut out = Vec::new();
    for ga in keys {
        let meta_data_version = apk
            .manifest_meta_data_versions
            .get(&ga)
            .cloned()
            .unwrap_or_default();
        let meta_inf_version =
            meta_inf_lookup_for_group_artifact(&ga, &apk.meta_inf_versions).unwrap_or_default();
        let agreement = match (meta_data_version.is_empty(), meta_inf_version.is_empty()) {
            (false, true) => "meta-only",
            (true, false) => "meta-inf-only",
            (false, false) => {
                if meta_data_version == meta_inf_version {
                    "agree"
                } else {
                    "divergent"
                }
            }
            (true, true) => continue, // empty row — neither surface had a version
        };
        let cpe_template = droidsaw_apk::sdk_inventory_metadata::rule_for_group_artifact(&ga)
            .and_then(|r| r.cpe_vendor_product)
            .map(|(v, p)| format!("cpe:2.3:a:{v}:{p}:"))
            .unwrap_or_default();
        out.push(SweepRow {
            apk_basename: apk_basename.clone(),
            package: package.clone(),
            group_artifact: ga,
            meta_data_version,
            meta_inf_version,
            agreement,
            cpe_template,
        });
    }
    Ok(out)
}

fn write_tsv(path: &Path, rows: &[SweepRow]) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut f = std::fs::File::create(path)?;
    writeln!(
        f,
        "apk_basename\tpackage\tgroup_artifact\tmeta_data_version\tmeta_inf_version\tagreement\tcpe_template",
    )?;
    for row in rows {
        writeln!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}",
            row.apk_basename,
            row.package,
            row.group_artifact,
            row.meta_data_version,
            row.meta_inf_version,
            row.agreement,
            row.cpe_template,
        )?;
    }
    Ok(())
}

#[test]
fn corpus_sbom_meta_data_versions_sweep() {
    let Some(root) = corpus_dir() else {
        eprintln!(
            "SKIP corpus_sbom_meta_data_versions_sweep: set {ENV_CORPUS}=<dir> to enable; corpus absent on this dev box is the local-dev normal state",
        );
        return;
    };
    let cap = sample_cap();
    let tsv_out = tsv_path();

    let apks = discover_apks(&root);
    let target_iter: Box<dyn Iterator<Item = &PathBuf>> = match cap {
        Some(n) => Box::new(apks.iter().take(n)),
        None => Box::new(apks.iter()),
    };

    let mut all_rows: Vec<SweepRow> = Vec::new();
    let mut parse_failures: Vec<(PathBuf, String)> = Vec::new();
    let mut apk_count: usize = 0;

    for path in target_iter {
        apk_count = apk_count.saturating_add(1);
        match sweep_one(path) {
            Ok(rows) => all_rows.extend(rows),
            Err(reason) => {
                eprintln!("FAIL {}: {reason}", path.display());
                parse_failures.push((path.clone(), reason));
            }
        }
    }

    if let Err(e) = write_tsv(&tsv_out, &all_rows) {
        eprintln!("WARN: could not write TSV to {}: {e}", tsv_out.display());
    } else {
        eprintln!("TSV: {}", tsv_out.display());
    }

    let meta_only = all_rows.iter().filter(|r| r.agreement == "meta-only").count();
    let meta_inf_only = all_rows.iter().filter(|r| r.agreement == "meta-inf-only").count();
    let agree = all_rows.iter().filter(|r| r.agreement == "agree").count();
    let divergent = all_rows.iter().filter(|r| r.agreement == "divergent").count();
    eprintln!(
        "corpus_sbom_meta_data_versions_sweep: apks={apk_count} rows={} meta-only={meta_only} meta-inf-only={meta_inf_only} agree={agree} divergent={divergent} parse_failures={}",
        all_rows.len(),
        parse_failures.len(),
    );

    // Hard fail only on parse panics / extraction errors. Divergence
    // and per-row absence are signal for the operator, not defects.
    assert!(
        parse_failures.is_empty(),
        "{} APKs failed to parse / extract (first few): {:?}",
        parse_failures.len(),
        parse_failures.iter().take(5).collect::<Vec<_>>(),
    );
}
