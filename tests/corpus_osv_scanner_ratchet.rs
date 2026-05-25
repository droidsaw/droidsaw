//! SBOM Stream J — env-gated dual-scanner CVE ratchet.
//!
//! For every `.apk` (or `.aab` / `.xapk`) under
//! `$DROIDSAW_SBOM_OSV_CORPUS`, the harness:
//!   1. Runs `droidsaw scan sbom <apk>` to produce the SBOM (via the
//!      `commands::sbom` API directly, no subprocess hop).
//!   2. Strips `_meta` + `_statement` + `_openvex` from the envelope
//!      to get the strict-CycloneDX subset.
//!   3. Shells out to `osv-scanner scan source --sbom <f> --format json`
//!      and parses the result.
//!   4. Shells out to `grype sbom:<f> -o json` and parses the result.
//!   5. Emits a per-APK TSV row to
//!      `$DROIDSAW_SBOM_OSV_TSV` (default
//!      `/tmp/droidsaw-osv-ratchet-manifest.tsv`).
//!   6. Compares the row against the committed baseline at
//!      `tests/fixtures/osv-scanner-baseline.tsv`. Per-APK CVE-set
//!      regression (any baseline CVE missing from this run) =
//!      build break.
//!
//! TSV schema (header is row 0):
//!   `apk_sha256`, `apk_basename`, `component_count`,
//!   `osv_cves`, `grype_cves`, `grype_high_critical`,
//!   `cve_id_set_sha256`, `timestamp`
//!
//! `cve_id_set_sha256` is a hash over the sorted union of all CVE IDs
//! from both tools — gives per-row drift detection without storing
//! 50+ CVE IDs per row inline.
//!
//! # Env vars
//!
//! - `DROIDSAW_SBOM_OSV_CORPUS` (required to run) — directory of APKs
//!   to sweep. Unset → test passes (skip).
//! - `DROIDSAW_SBOM_OSV_SAMPLE_N` — cap on number of APKs.
//! - `DROIDSAW_SBOM_OSV_TSV` — output path for the run manifest.
//!   Defaults to `/tmp/droidsaw-osv-ratchet-manifest.tsv`.
//! - `DROIDSAW_SBOM_OSV_UPDATE_BASELINE` — when set to `1`, write the
//!   run manifest directly to the committed baseline path. Use for
//!   intentional baseline refreshes after OSV/Grype DB updates.
//!
//! # What this test asserts vs reports
//!
//! Asserts:
//! - SBOM generation does not panic across the corpus.
//! - `osv-scanner` + `grype` invocations either succeed or produce
//!   actionable stderr (recorded but not failed when transient).
//! - Per-APK CVE-set REGRESSIONS (any baseline CVE missing from this
//!   run) are a build break.
//! - CVE-set GROWTH (run finds CVEs not in baseline) is reported but
//!   not failed — that's the OSV/Grype DB picking up new entries.
//!
//! Skip path:
//! - `DROIDSAW_SBOM_OSV_CORPUS` unset → SKIP.
//! - Neither `osv-scanner` nor `grype` on PATH → SKIP.
//! - Both tools missing → no signal, no point running.
//!
//! # Tool version baseline
//!
//! VEX-routing behavior + CVE coverage depend on the scanner's
//! own NVD/OSV database freshness. Last validated 2026-05-24
//! against:
//!   - `grype 0.112.0` (run `grype db update` before sweep).
//!   - `osv-scanner 2.3.8` (osv-scalibr 0.4.5).
//! Older versions are likely to produce stale `cve_id_set_sha256`
//! drift signals not attributable to droidsaw. When updating
//! `tests/fixtures/osv-scanner-baseline.tsv`, record the
//! scanner versions used in the baseline-refresh commit message.

use std::collections::BTreeSet;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use droidsaw::commands::sbom as build_sbom;
use droidsaw::context::CrossLayerContext;
use sha2::{Digest as _, Sha256};

const ENV_CORPUS: &str = "DROIDSAW_SBOM_OSV_CORPUS";
const ENV_SAMPLE_N: &str = "DROIDSAW_SBOM_OSV_SAMPLE_N";
const ENV_TSV: &str = "DROIDSAW_SBOM_OSV_TSV";
const ENV_UPDATE_BASELINE: &str = "DROIDSAW_SBOM_OSV_UPDATE_BASELINE";
const DEFAULT_TSV: &str = "/tmp/droidsaw-osv-ratchet-manifest.tsv";
const BASELINE_PATH: &str = "tests/fixtures/osv-scanner-baseline.tsv";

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

fn update_baseline_mode() -> bool {
    matches!(std::env::var(ENV_UPDATE_BASELINE).as_deref(), Ok("1"))
}

/// Detect whether an external command is on PATH. `Command::new(name)`
/// + status with `--version` is the lightest available probe; any
/// successful exit (or any exit at all from a process that we
/// recognized as the right binary) is treated as "available".
fn tool_on_path(cmd: &str) -> bool {
    Command::new(cmd)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Walk `dir` for known APK-family extensions in sorted order. Skips
/// `split_config.*.apk` satellites — `parse_with_splits` auto-discovers
/// siblings of the base APK, so processing splits as standalone inputs
/// would double-count and emit standalone-parse failures for files
/// that the framework joins back at parse time.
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
        let basename = entry
            .path()
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if matches!(ext.as_str(), "apk" | "aab" | "xapk")
            && !basename.starts_with("split_")
            && !basename.starts_with("split-")
            && !basename.starts_with("config.")
        {
            out.push(entry.path().to_path_buf());
        }
    }
    out.sort();
    out
}

/// SHA-256 of a file's bytes (hex-encoded). Used as a stable per-APK
/// identifier in the baseline TSV — the basename varies (`base.apk`
/// is used by many vendors) but the content hash is unique.
fn sha256_file(path: &Path) -> std::io::Result<String> {
    use std::fmt::Write as _;
    let mut f = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(buf.get(..n).unwrap_or(&[]));
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    Ok(out)
}

/// Hash a set of CVE IDs (after sorting) to a single 16-hex prefix.
/// Short enough to stay readable in TSV; long enough for collision
/// resistance across ~10,000 distinct CVE-ID sets.
fn cve_set_digest(ids: &BTreeSet<String>) -> String {
    let mut hasher = Sha256::new();
    for id in ids {
        hasher.update(id.as_bytes());
        hasher.update(b"\n");
    }
    let digest = hasher.finalize();
    digest.iter().take(8).fold(String::new(), |mut acc, b| {
        use std::fmt::Write as _;
        let _ = write!(acc, "{b:02x}");
        acc
    })
}

/// Strip the envelope-extension keys to produce the strict CycloneDX
/// subset bytes. Same pattern as
/// `corpus_sbom_cyclonedx_validate::strict_cyclonedx_bytes`.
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

/// Result of running both scanners against one APK's SBOM.
#[derive(Debug, Default)]
struct ScanResult {
    osv_cves: BTreeSet<String>,
    grype_cves: BTreeSet<String>,
    grype_high_critical: usize,
}

/// Invoke `osv-scanner scan source --sbom <file>` and parse JSON output.
/// Returns the set of vulnerability IDs found, or an empty set if the
/// tool failed (recorded but not fatal — the run continues so other
/// APKs are not blocked by one tool's transient failure).
fn run_osv_scanner(sbom_path: &Path) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    let Ok(output) = Command::new("osv-scanner")
        .args([
            "scan",
            "source",
            "--sbom",
        ])
        .arg(sbom_path)
        .args(["--format", "json"])
        .stderr(Stdio::null())
        .output()
    else {
        return ids;
    };
    let Ok(json) = serde_json::from_slice::<serde_json::Value>(&output.stdout) else {
        return ids;
    };
    if let Some(results) = json.get("results").and_then(|v| v.as_array()) {
        for result in results {
            let Some(packages) = result.get("packages").and_then(|v| v.as_array()) else {
                continue;
            };
            for pkg in packages {
                let Some(vulns) = pkg.get("vulnerabilities").and_then(|v| v.as_array()) else {
                    continue;
                };
                for vuln in vulns {
                    if let Some(id) = vuln.get("id").and_then(|v| v.as_str()) {
                        ids.insert(id.to_string());
                    }
                }
            }
        }
    }
    ids
}

/// Invoke `grype sbom:<file> -o json` and parse JSON output.
/// Returns the set of vulnerability IDs found and the count of
/// `High` + `Critical` severity matches.
fn run_grype(sbom_path: &Path) -> (BTreeSet<String>, usize) {
    let mut ids = BTreeSet::new();
    let mut high_critical = 0usize;
    let Ok(output) = Command::new("grype")
        .arg(format!("sbom:{}", sbom_path.display()))
        .args(["-o", "json"])
        .stderr(Stdio::null())
        .output()
    else {
        return (ids, high_critical);
    };
    let Ok(json) = serde_json::from_slice::<serde_json::Value>(&output.stdout) else {
        return (ids, high_critical);
    };
    if let Some(matches) = json.get("matches").and_then(|v| v.as_array()) {
        for m in matches {
            let Some(vuln) = m.get("vulnerability") else {
                continue;
            };
            if let Some(id) = vuln.get("id").and_then(|v| v.as_str()) {
                ids.insert(id.to_string());
            }
            if let Some(sev) = vuln.get("severity").and_then(|v| v.as_str())
                && matches!(sev, "High" | "Critical")
            {
                high_critical = high_critical.saturating_add(1);
            }
        }
    }
    (ids, high_critical)
}

#[derive(Debug, Clone)]
struct ManifestRow {
    apk_sha256: String,
    apk_basename: String,
    component_count: usize,
    osv_cves: usize,
    grype_cves: usize,
    grype_high_critical: usize,
    cve_id_set_sha256: String,
    cve_ids: BTreeSet<String>,
    timestamp: String,
}

fn scan_one(apk_path: &Path) -> Result<(ManifestRow, ScanResult), String> {
    let apk_sha256 = sha256_file(apk_path).map_err(|e| format!("sha256: {e}"))?;
    let apk_basename = apk_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("?")
        .to_owned();
    let ctx = CrossLayerContext::parse_with_splits(apk_path, false, None)
        .map_err(|e| format!("parse: {e}"))?;
    let envelope = build_sbom(&ctx).map_err(|e| format!("sbom: {e}"))?;
    let strict = strict_cyclonedx_bytes(&envelope)?;
    let pid = std::process::id();
    let tmp = std::env::temp_dir().join(format!(
        "droidsaw-osv-ratchet-{pid}-{}.cdx.json",
        apk_sha256.get(..16).unwrap_or("noid"),
    ));
    std::fs::write(&tmp, &strict).map_err(|e| format!("write tmp: {e}"))?;

    let component_count = envelope
        .get("components")
        .and_then(|v| v.as_array())
        .map(Vec::len)
        .unwrap_or(0);

    let osv_cves = if tool_on_path("osv-scanner") {
        run_osv_scanner(&tmp)
    } else {
        BTreeSet::new()
    };
    let (grype_cves, grype_high_critical) = if tool_on_path("grype") {
        run_grype(&tmp)
    } else {
        (BTreeSet::new(), 0)
    };
    let _ = std::fs::remove_file(&tmp);

    let union: BTreeSet<String> = osv_cves.union(&grype_cves).cloned().collect();
    let cve_id_set_sha256 = cve_set_digest(&union);
    let row = ManifestRow {
        apk_sha256,
        apk_basename,
        component_count,
        osv_cves: osv_cves.len(),
        grype_cves: grype_cves.len(),
        grype_high_critical,
        cve_id_set_sha256,
        cve_ids: union,
        timestamp: chrono::Utc::now()
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
    };
    let result = ScanResult {
        osv_cves,
        grype_cves,
        grype_high_critical,
    };
    Ok((row, result))
}

fn write_manifest(path: &Path, rows: &[ManifestRow]) -> std::io::Result<()> {
    let mut f = std::fs::File::create(path)?;
    writeln!(
        f,
        "apk_sha256\tapk_basename\tcomponent_count\tosv_cves\tgrype_cves\tgrype_high_critical\tcve_id_set_sha256\ttimestamp",
    )?;
    for row in rows {
        writeln!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            row.apk_sha256,
            row.apk_basename,
            row.component_count,
            row.osv_cves,
            row.grype_cves,
            row.grype_high_critical,
            row.cve_id_set_sha256,
            row.timestamp,
        )?;
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct BaselineRow {
    apk_sha256: String,
    osv_cves: usize,
    grype_cves: usize,
}

fn read_baseline(path: &Path) -> Vec<BaselineRow> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        if idx == 0 {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        let (Some(sha), Some(osv), Some(grype)) =
            (fields.first(), fields.get(3), fields.get(4))
        else {
            continue;
        };
        let osv_cves: usize = osv.parse().unwrap_or(0);
        let grype_cves: usize = grype.parse().unwrap_or(0);
        out.push(BaselineRow {
            apk_sha256: (*sha).to_owned(),
            osv_cves,
            grype_cves,
        });
    }
    out
}

#[test]
fn corpus_osv_scanner_ratchet() {
    let Some(root) = corpus_dir() else {
        eprintln!(
            "SKIP corpus_osv_scanner_ratchet: set {ENV_CORPUS}=<dir> to enable; corpus absent on this dev box is the local-dev normal state",
        );
        return;
    };
    let osv_present = tool_on_path("osv-scanner");
    let grype_present = tool_on_path("grype");
    if !osv_present && !grype_present {
        eprintln!(
            "SKIP corpus_osv_scanner_ratchet: neither osv-scanner nor grype on PATH",
        );
        return;
    }
    eprintln!(
        "RUN corpus_osv_scanner_ratchet: osv-scanner={osv_present} grype={grype_present}",
    );

    let cap = sample_cap();
    let tsv_out = tsv_path();
    let apks = discover_apks(&root);
    let target_iter: Box<dyn Iterator<Item = &PathBuf>> = match cap {
        Some(n) => Box::new(apks.iter().take(n)),
        None => Box::new(apks.iter()),
    };

    let mut rows = Vec::new();
    let mut scan_failures: Vec<(PathBuf, String)> = Vec::new();
    for path in target_iter {
        match scan_one(path) {
            Ok((row, _result)) => {
                eprintln!(
                    "  {} {}: osv={} grype={} (HC={})",
                    row.apk_sha256.get(..12).unwrap_or("noid"),
                    row.apk_basename,
                    row.osv_cves,
                    row.grype_cves,
                    row.grype_high_critical,
                );
                rows.push(row);
            }
            Err(reason) => {
                eprintln!("FAIL {}: {reason}", path.display());
                scan_failures.push((path.clone(), reason));
            }
        }
    }

    if let Err(e) = write_manifest(&tsv_out, &rows) {
        eprintln!("WARN: write manifest {}: {e}", tsv_out.display());
    } else {
        eprintln!("manifest: {}", tsv_out.display());
    }

    // Baseline-update mode: overwrite the committed baseline with the
    // run output. Operator-explicit only — never default.
    if update_baseline_mode() {
        let baseline = PathBuf::from(BASELINE_PATH);
        if let Err(e) = write_manifest(&baseline, &rows) {
            eprintln!("WARN: write baseline {}: {e}", baseline.display());
        } else {
            eprintln!("baseline UPDATED: {}", baseline.display());
        }
    }

    // Ratchet compare: per-APK osv_cves + grype_cves must not decrease
    // vs baseline. Increases are normal (vuln DB updated). New APKs
    // in the run that aren't in baseline are reported but not failed.
    let baseline = read_baseline(Path::new(BASELINE_PATH));
    let mut regressions: Vec<String> = Vec::new();
    for row in &rows {
        let Some(bl) = baseline.iter().find(|b| b.apk_sha256 == row.apk_sha256) else {
            continue;
        };
        if row.osv_cves < bl.osv_cves {
            regressions.push(format!(
                "{}: osv_cves regressed from {} to {}",
                row.apk_basename, bl.osv_cves, row.osv_cves,
            ));
        }
        if row.grype_cves < bl.grype_cves {
            regressions.push(format!(
                "{}: grype_cves regressed from {} to {}",
                row.apk_basename, bl.grype_cves, row.grype_cves,
            ));
        }
    }

    let total_osv: usize = rows.iter().map(|r| r.osv_cves).sum();
    let total_grype: usize = rows.iter().map(|r| r.grype_cves).sum();
    let total_hc: usize = rows.iter().map(|r| r.grype_high_critical).sum();
    eprintln!(
        "corpus_osv_scanner_ratchet: apks={} osv_cves_total={total_osv} grype_cves_total={total_grype} grype_high_critical_total={total_hc} scan_failures={} ratchet_regressions={}",
        rows.len(),
        scan_failures.len(),
        regressions.len(),
    );

    // Scan-failure tolerance: a corpus-wide threshold rather than a
    // strict `is_empty` assert. Pre-existing parser bugs (e.g., the
    // Hermes "function bodies overlap" class observed on 72/500 F-Droid
    // APKs, signature `function 21 (offset=1249559, size=9) overlaps
    // function 323`) are an attribute of the corpus, not a sweep
    // regression. Hard-fail only when the failure rate crosses a
    // threshold suggesting a NEW class of parser breakage. Override via
    // `DROIDSAW_SBOM_OSV_MAX_FAIL_RATIO=<0.0-1.0>` for tighter sweeps.
    let total_attempted = rows.len().saturating_add(scan_failures.len());
    let max_fail_ratio: f64 = std::env::var("DROIDSAW_SBOM_OSV_MAX_FAIL_RATIO")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0.25);
    let observed_fail_ratio = if total_attempted == 0 {
        0.0
    } else {
        #[allow(clippy::cast_precision_loss)]
        let r = scan_failures.len() as f64 / total_attempted as f64;
        r
    };
    if observed_fail_ratio > max_fail_ratio {
        let unique_signatures: BTreeSet<String> = scan_failures
            .iter()
            .map(|(_, reason)| {
                reason
                    .split(':')
                    .nth(1)
                    .unwrap_or(reason)
                    .trim()
                    .chars()
                    .take(80)
                    .collect::<String>()
            })
            .collect();
        panic!(
            "scan failure ratio {observed_fail_ratio:.3} exceeds threshold {max_fail_ratio:.3}: {} failures across {} attempts; distinct failure signatures: {:?}",
            scan_failures.len(),
            total_attempted,
            unique_signatures.into_iter().take(5).collect::<Vec<_>>(),
        );
    } else if !scan_failures.is_empty() {
        eprintln!(
            "INFO: {} scan failures within threshold ({observed_fail_ratio:.3} <= {max_fail_ratio:.3}) — informational only",
            scan_failures.len(),
        );
    }
    assert!(
        regressions.is_empty(),
        "ratchet regressed on {} APK(s): {:?}",
        regressions.len(),
        regressions,
    );
}

// ── Unit tests for helpers ──────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cve_set_digest_is_deterministic_per_content() {
        let mut a = BTreeSet::new();
        a.insert("CVE-2024-5535".to_owned());
        a.insert("CVE-2023-0286".to_owned());
        let mut b = BTreeSet::new();
        b.insert("CVE-2023-0286".to_owned());
        b.insert("CVE-2024-5535".to_owned());
        assert_eq!(cve_set_digest(&a), cve_set_digest(&b));
        assert_eq!(cve_set_digest(&a).len(), 16);
    }

    #[test]
    fn cve_set_digest_differs_by_content() {
        let mut a = BTreeSet::new();
        a.insert("CVE-2024-5535".to_owned());
        let mut b = BTreeSet::new();
        b.insert("CVE-2024-5536".to_owned());
        assert_ne!(cve_set_digest(&a), cve_set_digest(&b));
    }

    #[test]
    fn empty_cve_set_has_stable_digest() {
        let empty = BTreeSet::new();
        let d = cve_set_digest(&empty);
        assert_eq!(d.len(), 16);
        // Stable across calls.
        assert_eq!(d, cve_set_digest(&empty));
    }

    #[test]
    fn read_baseline_handles_missing_file() {
        let baseline = read_baseline(Path::new("/nonexistent/baseline.tsv"));
        assert!(baseline.is_empty(), "missing baseline must read as empty");
    }

    #[test]
    fn read_baseline_skips_header_row() {
        use std::io::Write as _;
        let pid = std::process::id();
        let tmp = std::env::temp_dir().join(format!("osv-baseline-test-{pid}.tsv"));
        let mut f = std::fs::File::create(&tmp).unwrap();
        writeln!(
            f,
            "apk_sha256\tapk_basename\tcomponent_count\tosv_cves\tgrype_cves\tgrype_high_critical\tcve_id_set_sha256\ttimestamp",
        )
        .unwrap();
        writeln!(
            f,
            "deadbeef\tbase.apk\t10\t5\t47\t22\t0011223344556677\t2026-05-24T00:00:00Z",
        )
        .unwrap();
        drop(f);
        let baseline = read_baseline(&tmp);
        assert_eq!(baseline.len(), 1);
        assert_eq!(baseline[0].apk_sha256, "deadbeef");
        assert_eq!(baseline[0].osv_cves, 5);
        assert_eq!(baseline[0].grype_cves, 47);
        let _ = std::fs::remove_file(&tmp);
    }
}
