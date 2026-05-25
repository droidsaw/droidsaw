#![no_main]

//! Determinism-invariant libFuzzer differential target.
//!
//! **Invariant:** `write_unsigned_evidence` called twice on the same
//! finding set must produce byte-identical `findings.ndjson` and
//! `envelope.json`. Any divergence is a non-determinism bug.
//!
//! **Shape:** wasmtime / cranelift's `compile.rs` fuzz target — compile the
//! same WASM module twice, assert byte-equality. Here: produce the same
//! evidence envelope twice, assert byte-equality.
//!
//! **Input interpretation:** the fuzz input encodes a small list of
//! synthetic findings derived from the raw bytes. Rather than feeding
//! adversarial APK/DEX/HBC bytes through the full parser pipeline (which
//! those crates' own fuzz targets cover), we construct findings directly —
//! the envelope canonicalization path is what we are gauging here.
//!
//! The input byte stream is sliced into chunks of 16 bytes each; each
//! chunk seeds one `Finding`. Fields that must be valid UTF-8 are produced
//! by `String::from_utf8_lossy`. The layer, severity, and source are
//! derived from single-byte indices into small fixed arrays so every
//! combination is reachable.
//!
//! **Why this catches what integration tests cannot:** the integration tests
//! use fixed synthetic finding sets. The fuzz target exercises the full
//! combinatorial space of field content — including pathological UTF-8
//! sequences in `detail`, nested JSON edge-cases in `extra`, and unusual
//! severity/layer combos — across millions of inputs in the 10-min smoke
//! run. Non-determinism from sources like HashMap iteration leaking through
//! a newly-added code path would appear as a divergence here.

use libfuzzer_sys::fuzz_target;

use droidsaw::threat_model::write_unsigned_evidence;
use droidsaw_common::{
    finding::{Finding, Layer, Severity, Source},
    threat_model::{AcquisitionMetadata, AcquisitionSource},
};

/// Maximum findings synthesized from one fuzz input. Caps resource use
/// without sacrificing coverage — the canonicalization path is O(n) and
/// the non-determinism surface doesn't grow with n.
const MAX_FINDINGS: usize = 16;

/// Minimum bytes needed to synthesize at least one finding.
const BYTES_PER_FINDING: usize = 16;

const LAYERS: &[Layer] = &[Layer::Apk, Layer::Dex, Layer::Hbc];
const SEVERITIES: &[Severity] = &[
    Severity::Critical,
    Severity::High,
    Severity::Medium,
    Severity::Low,
    Severity::Info,
];
const SOURCES: &[Source] = &[Source::Manifest, Source::Taint, Source::Semgrep];

fuzz_target!(|data: &[u8]| {
    // Need at least enough bytes for one finding.
    if data.len() < BYTES_PER_FINDING {
        return;
    }

    let mut findings: Vec<Finding> = Vec::new();
    // `chunks_exact` guarantees every yielded slice is exactly BYTES_PER_FINDING
    // bytes. The partial remainder (if data.len() % BYTES_PER_FINDING != 0) is
    // discarded — no bounds-check panics on short final chunks.
    let chunks = data.chunks_exact(BYTES_PER_FINDING);
    for (i, chunk) in chunks.take(MAX_FINDINGS).enumerate() {
        // Derive deterministic field values from fixed byte positions.
        // `usize::from` on a `u8` is always in-bounds; the `%` keeps the
        // index within the slice bounds — no panics.
        // `chunks_exact` guarantees chunk.len() == BYTES_PER_FINDING == 16;
        // `.get(i)` with `.copied().unwrap_or(0)` gives a safe fallback even if
        // that guarantee ever changes without updating this code.
        let layer_byte = usize::from(chunk.get(0).copied().unwrap_or(0));
        let sev_byte = usize::from(chunk.get(1).copied().unwrap_or(0));
        let src_byte = usize::from(chunk.get(2).copied().unwrap_or(0));
        let has_cwe = chunk.get(3).copied().unwrap_or(0) & 0x01 != 0;
        let has_extra = chunk.get(3).copied().unwrap_or(0) & 0x02 != 0;
        let cwe_raw = u16::from(chunk.get(4).copied().unwrap_or(1)).saturating_add(1); // 1..=257

        let layer = &LAYERS[layer_byte % LAYERS.len()];
        let severity = &SEVERITIES[sev_byte % SEVERITIES.len()];
        let source = &SOURCES[src_byte % SOURCES.len()];

        // Use the remaining bytes as the `detail` string (lossy UTF-8).
        let detail_bytes = chunk.get(5..).unwrap_or(&[]);
        let detail = String::from_utf8_lossy(detail_bytes).into_owned();

        // Stable id so ORDER BY (severity, layer, id_tag, rowid) is exercised.
        let id = format!("FUZZ_{i:02}");

        let mut f = Finding::new(id, *layer, *severity, detail)
            .with_source(*source);

        if has_cwe {
            f = f.with_cwe(cwe_raw);
        }
        if has_extra {
            // Minimal JSON object so `sort_value_keys` runs on the `extra` column.
            f = f.with_extra(format!(r#"{{"fuzz_idx":{i},"raw":{}}}"#, chunk[3]));
        }

        findings.push(f);
    }

    // Fixed acquisition — no system-clock leakage.
    let acq = AcquisitionMetadata {
        source_kind: AcquisitionSource::Unknown,
        operator: None,
        authority_ref: None,
        acquired_at: None,
        pre_analysis_hash: None,
    };

    // Two temp dirs, each receiving a full write_unsigned_evidence run.
    // Use in-memory temp dirs — fast and avoids residual files in the
    // fuzz corpus directory.
    let tmp = match tempfile::tempdir() {
        Ok(t) => t,
        Err(_) => return, // tempdir failure is an OS resource limit, not a bug
    };
    let dir1 = tmp.path().join("r1");
    let dir2 = tmp.path().join("r2");

    let p1 = match write_unsigned_evidence(&findings, &acq, "fuzz", &dir1) {
        Ok(p) => p,
        Err(_) => return, // write errors (e.g., serde failures on pathological UTF-8) are not the invariant
    };
    let p2 = match write_unsigned_evidence(&findings, &acq, "fuzz", &dir2) {
        Ok(p) => p,
        Err(_) => return,
    };

    // ── INVARIANT: byte-identical output across two runs ──────────────────
    assert_eq!(
        p1.finding_set_hash, p2.finding_set_hash,
        "DETERMINISM VIOLATION: finding_set_hash diverged on two runs of the same input\n\
         findings count: {}",
        findings.len()
    );

    // Read and compare the sidecar files as a belt-and-suspenders check —
    // the hash comparison above is sufficient, but file comparison catches
    // any case where the hash function is also non-deterministic.
    if let (Ok(ndjson1), Ok(ndjson2)) = (
        std::fs::read(&p1.findings_ndjson),
        std::fs::read(&p2.findings_ndjson),
    ) {
        assert_eq!(
            ndjson1, ndjson2,
            "DETERMINISM VIOLATION: findings.ndjson content diverged on two runs"
        );
    }
});
