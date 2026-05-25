//! Acceptance-gate coverage for semgrep user-rules composition.
//!
//! Five cases plus clap-surface checks for both subcommands (`audit` +
//! `scan semgrep`). All composition cases use the `_with_env` test
//! seam so process-global env state cannot race the tests; the env-var
//! path itself is exercised by passing a synthesised env string.

use std::path::PathBuf;
use std::process::Command;

use droidsaw::semgrep::{compose_config_args_with_env, SemgrepArgs};

fn args(rules: &[&str], no_auto: bool) -> SemgrepArgs {
    SemgrepArgs {
        rules: rules.iter().map(PathBuf::from).collect(),
        no_auto,
    }
}

fn env_string(parts: &[&str]) -> String {
    let sep = if cfg!(windows) { ';' } else { ':' };
    parts.join(&sep.to_string())
}

// (1) `--rules <path>` with a single local rule file.
#[test]
fn case_1_single_rules_path() {
    let v = compose_config_args_with_env(&args(&["./local-rule.yml"], false), None).unwrap();
    assert_eq!(
        v,
        vec![
            "--config",
            "auto",
            "--config",
            "./local-rule.yml",
        ],
        "single --rules path must compose `--config auto` then `--config <path>` \
(user rules go LAST per Q1: user wins on rule-id collision)",
    );
}

// (2) `--rules <path1> --rules <path2>` composing two sources.
#[test]
fn case_2_multi_rules_path() {
    let v = compose_config_args_with_env(
        &args(&["./team-rules.yml", "./pinned-cwe.yml"], false),
        None,
    )
    .unwrap();
    assert_eq!(
        v,
        vec![
            "--config",
            "auto",
            "--config",
            "./team-rules.yml",
            "--config",
            "./pinned-cwe.yml",
        ],
    );
}

// (3) Env-only composition (no --rules CLI flag, env var supplies paths).
#[test]
fn case_3_env_only_composition() {
    let env = env_string(&["./env-team.yml", "./env-cwe.yml"]);
    let v = compose_config_args_with_env(&SemgrepArgs::default(), Some(&env)).unwrap();
    assert_eq!(
        v,
        vec![
            "--config",
            "auto",
            "--config",
            "./env-team.yml",
            "--config",
            "./env-cwe.yml",
        ],
    );
}

// (4) `--no-auto` error message — actionable + names both rule sources.
#[test]
fn case_4_no_auto_no_rules_errors() {
    let err = compose_config_args_with_env(&args(&[], true), None).unwrap_err();
    let msg = err.to_string();
    // Actionability: error must name both knobs the operator can pull.
    assert!(
        msg.contains("--rules"),
        "error message must name --rules; got {msg:?}",
    );
    assert!(
        msg.contains("DROIDSAW_SEMGREP_RULES"),
        "error message must name DROIDSAW_SEMGREP_RULES; got {msg:?}",
    );
    assert!(
        msg.contains("--no-auto"),
        "error message must name --no-auto so operator knows the third option; got {msg:?}",
    );
}

// (5) Default behavior — no flags, no env — produces the prior `--config auto`.
//     This is the BACKWARD-COMPAT guarantee.
#[test]
fn case_5_default_backward_compat() {
    let v = compose_config_args_with_env(&SemgrepArgs::default(), None).unwrap();
    assert_eq!(
        v,
        vec!["--config", "auto"],
        "default SemgrepArgs with no env must produce identical args to the prior \
hardcoded form `--config auto`; this is the backward-compat invariant",
    );
}

// Bonus: env merges WITH cli rules (cli first, env after).
#[test]
fn cli_and_env_merge() {
    let env = env_string(&["env.yml"]);
    let v = compose_config_args_with_env(&args(&["cli.yml"], false), Some(&env)).unwrap();
    assert_eq!(
        v,
        vec![
            "--config",
            "auto",
            "--config",
            "cli.yml",
            "--config",
            "env.yml",
        ],
    );
}

// Bonus: --no-auto satisfied by env-only is OK.
#[test]
fn no_auto_satisfied_by_env_only() {
    let env = env_string(&["env-only.yml"]);
    let v = compose_config_args_with_env(&args(&[], true), Some(&env)).unwrap();
    assert_eq!(v, vec!["--config", "env-only.yml"]);
}

// ── clap surface: both subcommands accept --rules / --no-auto ──────

fn droidsaw_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_droidsaw"))
}

fn run_help(subcmd: &[&str]) -> String {
    let out = Command::new(droidsaw_bin())
        .args(subcmd)
        .arg("--help")
        .output()
        .expect("droidsaw binary present");
    assert!(out.status.success(), "help must exit 0; got {:?}", out.status);
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn audit_help_documents_user_rules_composition() {
    let h = run_help(&["audit"]);
    assert!(h.contains("--rules"), "audit --help must list --rules; got:\n{h}");
    assert!(h.contains("--no-auto"), "audit --help must list --no-auto; got:\n{h}");
    assert!(
        h.contains("DROIDSAW_SEMGREP_RULES"),
        "audit --help must mention the env var; got:\n{h}",
    );
}

#[test]
fn scan_semgrep_help_documents_user_rules_composition() {
    let h = run_help(&["scan", "semgrep"]);
    assert!(h.contains("--rules"), "scan semgrep --help must list --rules; got:\n{h}");
    assert!(h.contains("--no-auto"), "scan semgrep --help must list --no-auto; got:\n{h}");
    assert!(
        h.contains("does not ship") || h.contains("Bring your own") || h.contains("bring your own"),
        "scan semgrep --help must clarify droidsaw does NOT ship rules; got:\n{h}",
    );
}

#[test]
fn audit_accepts_rules_and_no_auto_flags() {
    // Validate clap parses both flags without conflict; we use `--help`
    // as a non-destructive terminator so no APK is touched.
    let out = Command::new(droidsaw_bin())
        .args([
            "audit",
            "--rules",
            "/tmp/dummy-a.yml",
            "--rules",
            "/tmp/dummy-b.yml",
            "--no-auto",
            "--help",
        ])
        .output()
        .expect("droidsaw binary present");
    assert!(
        out.status.success(),
        "audit must accept --rules x2 + --no-auto without conflict; got status {:?}, stderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr),
    );
}

#[test]
fn scan_semgrep_accepts_rules_and_no_auto_flags() {
    let out = Command::new(droidsaw_bin())
        .args([
            "scan",
            "semgrep",
            "--rules",
            "/tmp/dummy.yml",
            "--no-auto",
            "--help",
        ])
        .output()
        .expect("droidsaw binary present");
    assert!(
        out.status.success(),
        "scan semgrep must accept --rules + --no-auto; got status {:?}, stderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr),
    );
}
