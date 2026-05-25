//! Property tests for byte-preserving `compose_argv`.
//!
//! Acceptance gate: `top-semgrep-argv-osstring-preservation`.
//! Non-utf8 path test is `#[cfg(unix)]` — `OsStringExt::from_vec` is
//! unix-only; Windows paths are utf-16 by spec.

use std::path::PathBuf;

use droidsaw::semgrep::{
    compose_argv_with_env, compose_config_args_with_env, SemgrepArgs, SemgrepError,
};

/// Core property: non-utf8 bytes round-trip byte-for-byte through `compose_argv`.
#[cfg(unix)]
#[test]
fn non_utf8_path_round_trips_through_compose_argv() {
    use std::os::unix::ffi::OsStringExt;
    let raw = b"\xff/rule.yml".to_vec();
    let path = PathBuf::from(std::ffi::OsString::from_vec(raw.clone()));
    let sg = SemgrepArgs { rules: vec![path], no_auto: false };
    let argv = compose_argv_with_env(&sg, None).unwrap();
    // ["--config", "auto", "--config", "\xff/rule.yml"]
    assert_eq!(argv[3].as_encoded_bytes(), raw.as_slice());
}

/// Lossy counterpart: `compose_config_args` substitutes U+FFFD for non-utf8 bytes.
#[cfg(unix)]
#[test]
fn non_utf8_path_is_lossy_in_compose_config_args() {
    use std::os::unix::ffi::OsStringExt;
    let path = PathBuf::from(std::ffi::OsString::from_vec(b"\xff/rule.yml".to_vec()));
    let sg = SemgrepArgs { rules: vec![path], no_auto: false };
    let argv = compose_config_args_with_env(&sg, None).unwrap();
    assert!(argv[3].contains('\u{FFFD}'), "expected U+FFFD substitution, got {:?}", argv[3]);
}

/// On utf-8 paths both functions produce byte-identical tokens.
#[test]
fn utf8_paths_identical_in_both_variants() {
    use std::ffi::OsStr;
    let sg = SemgrepArgs {
        rules: vec![PathBuf::from("./a.yml"), PathBuf::from("./b.yml")],
        no_auto: false,
    };
    let s_argv = compose_config_args_with_env(&sg, None).unwrap();
    let os_argv = compose_argv_with_env(&sg, None).unwrap();
    assert_eq!(s_argv.len(), os_argv.len());
    for (s, os) in s_argv.iter().zip(os_argv.iter()) {
        assert_eq!(OsStr::new(s), os.as_os_str());
    }
}

/// `NoRuleSource` fires in both variants.
#[test]
fn no_rule_source_fires_in_both() {
    let sg = SemgrepArgs { rules: vec![], no_auto: true };
    assert!(matches!(compose_config_args_with_env(&sg, None), Err(SemgrepError::NoRuleSource)));
    assert!(matches!(compose_argv_with_env(&sg, None), Err(SemgrepError::NoRuleSource)));
}
