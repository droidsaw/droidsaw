//! End-to-end exit-code and stdout-envelope contract through the spawned
//! binary. Every failure must emit the typed JSON error envelope on
//! stdout; `--help`/`--version` keep their documented plain-text exit-0
//! convention. Each test spawns the real binary: the assertions cover the
//! exact surface a CI wrapper or agent observes.

use std::process::{Command, Output};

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
