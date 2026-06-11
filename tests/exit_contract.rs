//! End-to-end exit-code and stdout-envelope contract through the spawned
//! binary. Every failure must emit the typed JSON error envelope on
//! stdout; `--help`/`--version` keep their documented plain-text exit-0
//! convention. Each test spawns the real binary: the assertions cover the
//! exact surface a CI wrapper or agent observes.

use std::io::Write as _;
use std::process::{Command, Output};

use zip::write::SimpleFileOptions;
use zip::ZipWriter;

/// START_ELEMENT with header_size=32 (canonical 16). Parses to a valid
/// `<manifest>` root and yields one Medium `AXML_NON_CANONICAL_HEADER_SIZE`
/// finding — a deterministic Medium-severity signal (and no Critical) for
/// the gate tests.
const NON_CANONICAL_HEADER_AXML: [u8; 172] = [
    0x03, 0x00, 0x08, 0x00, 0xac, 0x00, 0x00, 0x00, 0x01, 0x00, 0x1c, 0x00,
    0x44, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x01, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x0e, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x08, 0x08, 0x6d, 0x61, 0x6e, 0x69, 0x66, 0x65, 0x73,
    0x74, 0x00, 0x09, 0x09, 0x74, 0x65, 0x73, 0x74, 0x5f, 0x61, 0x74, 0x74,
    0x72, 0x00, 0x00, 0x00, 0x02, 0x01, 0x20, 0x00, 0x48, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xff, 0xff, 0xff, 0xff, 0x01, 0x00, 0x00, 0x00, 0x14, 0x00, 0x14, 0x00,
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
    0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x03,
    0x00, 0x00, 0x00, 0x00, 0x03, 0x01, 0x10, 0x00, 0x18, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x00, 0x00, 0x00, 0x00,
];

/// Minimal single-entry APK whose audit deterministically emits at least
/// one Medium finding (and no Critical ones).
fn write_finding_bearing_apk(test_tag: &str) -> std::path::PathBuf {
    let pid = std::process::id();
    let path = std::env::temp_dir().join(format!("exit-contract-{pid}-{test_tag}.apk"));
    let file = std::fs::File::create(&path).expect("create tempfile");
    let mut zw = ZipWriter::new(file);
    let opts: SimpleFileOptions =
        SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    zw.start_file("AndroidManifest.xml", opts).expect("start entry");
    zw.write_all(&NON_CANONICAL_HEADER_AXML).expect("write axml");
    zw.finish().expect("finalize zip");
    path
}

fn run_droidsaw(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_droidsaw"))
        .args(args)
        .output()
        .expect("spawn droidsaw")
}

fn stdout_json(out: &Output) -> serde_json::Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout must be valid JSON (got error {e}): {:?}",
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

fn envelope_code(out: &Output) -> String {
    stdout_json(out)["error"]["code"]
        .as_str()
        .expect("envelope carries error.code")
        .to_owned()
}

#[test]
fn help_exits_zero_with_plain_text() {
    let out = run_droidsaw(&["--help"]);
    assert_eq!(out.status.code(), Some(0), "--help exits 0 (clap convention)");
    assert!(
        !out.stdout.is_empty(),
        "--help prints usage text on stdout"
    );
}

#[test]
fn bad_flag_emits_user_input_envelope_on_stdout() {
    // The historical bypass: clap errors exited 2 with ZERO stdout bytes,
    // violating "every failure is a typed JSON envelope on stdout".
    let out = run_droidsaw(&["--definitely-not-a-flag"]);
    assert_eq!(out.status.code(), Some(2), "argv error exits EXIT_ERROR");
    assert_eq!(envelope_code(&out), "USER_INPUT");
    assert!(
        !out.stderr.is_empty(),
        "human-readable clap text still reaches stderr"
    );
}

#[test]
fn bad_subcommand_emits_user_input_envelope() {
    let out = run_droidsaw(&["not-a-subcommand", "x.apk"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(envelope_code(&out), "USER_INPUT");
}

#[test]
fn unknown_format_value_classifies_configuration() {
    // Value-level misconfiguration is CONFIGURATION, not INTERNAL
    // ("file a bug"). The format check runs before any input parse, so a
    // nonexistent input path proves the ordering too.
    let out = run_droidsaw(&["audit", "/nonexistent/x.apk", "--format=bogus"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(envelope_code(&out), "CONFIGURATION");
}

#[test]
fn unknown_mode_value_classifies_configuration() {
    let out = run_droidsaw(&["audit", "/nonexistent/x.apk", "--mode=bogus"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(envelope_code(&out), "CONFIGURATION");
}

#[test]
fn unknown_fail_on_value_classifies_configuration() {
    let out = run_droidsaw(&["audit", "/nonexistent/x.apk", "--fail-on=bogus"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(envelope_code(&out), "CONFIGURATION");
}

#[test]
fn fail_on_gates_exit_code_on_default_json_path() {
    let apk = write_finding_bearing_apk("gate-json");
    let apk_s = apk.to_str().expect("utf8 temp path");

    // Positive control: a Medium finding is present, so gating at medium
    // (or anything below) trips the reserved exit code — and stdout still
    // carries the NORMAL audit envelope, not an error envelope.
    let gated = run_droidsaw(&["audit", apk_s, "--mode=basic", "--fail-on=medium"]);
    assert_eq!(
        gated.status.code(),
        Some(1),
        "findings at/above medium must exit EXIT_FINDINGS; stderr: {:?}",
        String::from_utf8_lossy(&gated.stderr)
    );
    let envelope = stdout_json(&gated);
    assert!(
        envelope.get("error").is_none(),
        "gated exit still carries the audit envelope, not an error envelope"
    );
    assert!(
        envelope["findings"]
            .as_array()
            .expect("audit envelope findings array")
            .iter()
            .any(|f| f["severity"] == "Medium"),
        "positive control: the Medium finding is present in the output"
    );

    // Above the loudest emitted severity: completes clean.
    let above = run_droidsaw(&["audit", apk_s, "--mode=basic", "--fail-on=critical"]);
    assert_eq!(
        above.status.code(),
        Some(0),
        "no Critical finding in this fixture, so --fail-on=critical exits 0"
    );

    // Negative control: without the flag the exit contract is unchanged.
    let ungated = run_droidsaw(&["audit", apk_s, "--mode=basic"]);
    assert_eq!(ungated.status.code(), Some(0));

    let _ = std::fs::remove_file(&apk);
}

#[test]
fn fail_on_gates_exit_code_on_sarif_path() {
    // The gate must hold on every output format, not just the default
    // JSON envelope. This also covers the unsigned-evidence arm by
    // proxy: both the SARIF and unsigned-evidence arms gate through the
    // same typed `gate_fail_on_findings(&findings, _)` helper, while the
    // default-JSON arm uses the separate envelope-walking `gate_fail_on_json`
    // (pinned above). The two distinct gate implementations are both
    // exercised; unsigned-evidence reuses the typed one tested here.
    let apk = write_finding_bearing_apk("gate-sarif");
    let apk_s = apk.to_str().expect("utf8 temp path");

    let gated = run_droidsaw(&[
        "audit", apk_s, "--mode=basic", "--format=sarif", "--fail-on=info",
    ]);
    assert_eq!(gated.status.code(), Some(1));
    // stdout is the SARIF report, still valid JSON, not an error envelope.
    let sarif = stdout_json(&gated);
    assert!(sarif.get("error").is_none());
    assert_eq!(sarif["version"], "2.1.0");

    let above = run_droidsaw(&[
        "audit", apk_s, "--mode=basic", "--format=sarif", "--fail-on=critical",
    ]);
    assert_eq!(above.status.code(), Some(0));

    let _ = std::fs::remove_file(&apk);
}

