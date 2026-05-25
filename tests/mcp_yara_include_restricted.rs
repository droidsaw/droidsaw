//! Integration tests for the MCP `apk_yara` include/import restriction.
//!
//! Acceptance gates:
//!
//! 1. `include "<path>"` is rejected with a typed error.
//! 2. `import "<file_module>"` (non-allowlisted) is rejected.
//! 3. `import "pe"` (builtin allowlisted) is accepted.
//! 4. `import "math"` (builtin allowlisted) is accepted.
//! 5. Other allowlisted builtins are accepted.
//! 6. No regression on plain rules (no directives).
//!
//! ## What is under test
//!
//! The pure boundary function
//! `droidsaw_apk::yara_scan::compile_rules_str_restricted` is tested directly.
//! This pins the load-bearing security gate without needing a live MCP
//! transport or a real APK file. The MCP handler in `src/mcp/mod.rs` is a
//! thin wrapper that calls `commands::yara()` which calls this function for
//! the `rules_src` (inline) path.
//!
//! ## Threat model
//!
//! An MCP caller submits a YARA rule string containing `include "/etc/passwd"`.
//! Without the restriction, `yara-x` would attempt to read that file as YARA
//! source during compilation, leaking filesystem content via compiler error
//! messages. With `compile_rules_str_restricted`, the pre-scan catches the
//! directive before the compiler is invoked and returns a typed error that does
//! not expose the file's contents.

use droidsaw_apk::error::ApkError;
use droidsaw_apk::yara_scan::{compile_rules_str_restricted, scan_bytes, MCP_ALLOWED_YARA_MODULES};

// ── include rejection (core security gate) ───────────────────────────────

/// Primary attack path: `include "/etc/passwd"` must be rejected before the
/// compiler reads any file.
#[test]
fn include_etc_passwd_rejected() {
    let src = r#"
        include "/etc/passwd"
        rule dummy { condition: false }
    "#;
    let err = compile_rules_str_restricted(&[("mcp", src)])
        .expect_err("include /etc/passwd must be rejected");
    assert!(
        matches!(err, ApkError::YaraRuleSourceRestricted { ref directive, .. } if directive == "include"),
        "error must be YaraRuleSourceRestricted{{directive=include}}, got {err:?}"
    );
}

/// Path traversal variant: `include "../../etc/shadow"`.
#[test]
fn include_path_traversal_rejected() {
    let src = r#"include "../../etc/shadow""#;
    let err = compile_rules_str_restricted(&[("mcp", src)])
        .expect_err("path-traversal include must be rejected");
    match &err {
        ApkError::YaraRuleSourceRestricted { directive, detail } => {
            assert_eq!(directive, "include");
            assert_eq!(detail, "../../etc/shadow");
        }
        other => panic!("expected YaraRuleSourceRestricted, got {other:?}"),
    }
}

/// `include` with a relative path (no traversal) is also rejected — there is
/// no safe subset of `include` at the MCP boundary.
#[test]
fn include_relative_path_rejected() {
    let src = r#"include "helper_rules.yar""#;
    let err = compile_rules_str_restricted(&[("mcp", src)])
        .expect_err("relative include must be rejected");
    assert!(
        matches!(err, ApkError::YaraRuleSourceRestricted { ref directive, .. } if directive == "include"),
        "expected YaraRuleSourceRestricted{{directive=include}}, got {err:?}"
    );
}

/// `include` in a YARA string literal must NOT be treated as a directive.
#[test]
fn include_in_string_literal_is_not_rejected() {
    let src = r#"
        rule mentions_include {
            strings:
                $a = "include"
                $b = "include \"/etc/passwd\""
            condition:
                $a or $b
        }
    "#;
    compile_rules_str_restricted(&[("mcp", src)])
        .expect("include inside a string literal must not trigger rejection");
}

/// `include` inside a `//` line comment must NOT trigger rejection.
#[test]
fn include_in_line_comment_is_not_rejected() {
    let src = r#"
        // include "/etc/passwd" — attacker comment, must be ignored
        rule legit { condition: false }
    "#;
    compile_rules_str_restricted(&[("mcp", src)])
        .expect("include in line comment must not trigger rejection");
}

/// `include` inside a `/* */` block comment must NOT trigger rejection.
#[test]
fn include_in_block_comment_is_not_rejected() {
    let src = r#"
        /* include "/etc/passwd" */
        rule legit { condition: false }
    "#;
    compile_rules_str_restricted(&[("mcp", src)])
        .expect("include in block comment must not trigger rejection");
}

// ── import rejection (non-allowlisted modules) ───────────────────────────

/// `import "dex"` — in BUILTIN_MODULES but not on the MCP allowlist.
#[test]
fn import_dex_module_rejected() {
    let src = r#"
        import "dex"
        rule dummy { condition: false }
    "#;
    let err = compile_rules_str_restricted(&[("mcp", src)])
        .expect_err("import dex must be rejected");
    // Accept either the pre-scan typed error OR the compiler's ban_module error.
    assert!(
        matches!(
            err,
            ApkError::YaraRuleSourceRestricted { ref directive, .. } if directive == "import"
        ) || matches!(err, ApkError::Yara { .. }),
        "expected YaraRuleSourceRestricted{{directive=import}} or Yara, got {err:?}"
    );
}

/// `import "macho"` — in BUILTIN_MODULES but not on the MCP allowlist.
#[test]
fn import_macho_module_rejected() {
    let src = r#"
        import "macho"
        rule dummy { condition: false }
    "#;
    let err = compile_rules_str_restricted(&[("mcp", src)])
        .expect_err("import macho must be rejected");
    assert!(
        matches!(err, ApkError::YaraRuleSourceRestricted { .. } | ApkError::Yara { .. }),
        "expected restriction or yara error, got {err:?}"
    );
}

// ── import acceptance (allowlisted builtins) ─────────────────────────────

/// `import "pe"` — primary allowlisted PE analysis module.
#[test]
fn import_pe_module_accepted() {
    let src = r#"
        import "pe"
        rule check_pe { condition: false }
    "#;
    compile_rules_str_restricted(&[("mcp", src)]).expect("import pe must be accepted");
}

/// `import "elf"` — allowlisted ELF analysis module.
#[test]
fn import_elf_module_accepted() {
    let src = r#"
        import "elf"
        rule check_elf { condition: false }
    "#;
    compile_rules_str_restricted(&[("mcp", src)]).expect("import elf must be accepted");
}

/// `import "math"` — allowlisted entropy/statistical analysis module.
#[test]
fn import_math_module_accepted() {
    let src = r#"
        import "math"
        rule check_entropy { condition: false }
    "#;
    compile_rules_str_restricted(&[("mcp", src)]).expect("import math must be accepted");
}

/// `import "hash"` — allowlisted hash-function module.
#[test]
fn import_hash_module_accepted() {
    let src = r#"
        import "hash"
        rule check_hash { condition: false }
    "#;
    compile_rules_str_restricted(&[("mcp", src)]).expect("import hash must be accepted");
}

/// `import "cuckoo"` — allowlisted dynamic-analysis module.
///
/// yara-x may or may not compile in the cuckoo module depending on feature
/// flags. If the module is absent, yara-x returns `UnknownModule` which maps
/// to `ApkError::Yara`. The test accepts both outcomes: compiled-in (Ok) and
/// compiled-out (Err::Yara) — the important invariant is that the module is
/// NOT rejected as `YaraRuleSourceRestricted`.
#[test]
fn import_cuckoo_module_accepted_or_unknown() {
    let src = r#"
        import "cuckoo"
        rule check_cuckoo { condition: false }
    "#;
    match compile_rules_str_restricted(&[("mcp", src)]) {
        Ok(_) => {} // cuckoo is compiled in — fine.
        Err(ApkError::Yara { .. }) => {} // module not compiled in — fine.
        Err(ApkError::YaraRuleSourceRestricted { .. }) => {
            panic!("cuckoo is on the allowlist and must not be rejected as YaraRuleSourceRestricted");
        }
        Err(other) => panic!("unexpected error for allowlisted cuckoo: {other:?}"),
    }
}

/// Closed-feedback gauge: the MCP_ALLOWED_YARA_MODULES allowlist contains
/// exactly the documented set. Any future change that adds or removes a
/// module from the allowlist must also update this test.
#[test]
fn allowed_modules_closed_set() {
    let expected: std::collections::BTreeSet<&str> = [
        "pe", "elf", "math", "hash", "cuckoo", "string", "time", "console",
    ]
    .iter()
    .copied()
    .collect();
    let actual: std::collections::BTreeSet<&str> =
        MCP_ALLOWED_YARA_MODULES.iter().copied().collect();
    assert_eq!(
        actual, expected,
        "MCP_ALLOWED_YARA_MODULES diverged from the documented closed set; \
         update both the allowlist and this test when adding modules"
    );
}

// ── plain rule (no restricted directives) ────────────────────────────────

/// A plain rule with no `include` or `import` must compile and run correctly.
/// This confirms the restriction does not break normal YARA functionality.
#[test]
fn plain_rule_compiles_and_matches() {
    let src = r#"
        rule credential_pattern {
            strings:
                $aws_key = /AKIA[0-9A-Z]{16}/
            condition:
                $aws_key
        }
    "#;
    let rules = compile_rules_str_restricted(&[("mcp", src)])
        .expect("plain rule must compile under restricted mode");
    let matches = scan_bytes(&rules, "test", b"found AKIAIOSFODNN7EXAMPLE here");
    assert_eq!(matches.len(), 1, "plain rule must fire on matching input");
    assert_eq!(matches[0].rule, "credential_pattern");
}

/// Multiple namespaces work correctly under restricted mode.
#[test]
fn multiple_namespaces_work() {
    let sources: &[(&str, &str)] = &[
        (
            "ns1",
            r#"rule a { strings: $x = "alpha" condition: $x }"#,
        ),
        (
            "ns2",
            r#"rule b { strings: $y = "beta" condition: $y }"#,
        ),
    ];
    let rules = compile_rules_str_restricted(sources)
        .expect("multiple namespaces must compile under restricted mode");
    let m = scan_bytes(&rules, "buf", b"alpha and beta");
    assert_eq!(m.len(), 2);
    let rule_names: std::collections::BTreeSet<_> = m.iter().map(|r| r.rule.as_str()).collect();
    assert!(rule_names.contains("a") && rule_names.contains("b"));
}

/// Mixed namespace: if the second namespace contains `include`, the whole
/// compilation must be rejected (even though the first namespace is clean).
#[test]
fn include_in_second_namespace_rejected() {
    let sources: &[(&str, &str)] = &[
        ("clean", r#"rule ok { condition: false }"#),
        ("evil", r#"include "/etc/hosts""#),
    ];
    let err = compile_rules_str_restricted(sources)
        .expect_err("include in second namespace must be rejected");
    assert!(
        matches!(err, ApkError::YaraRuleSourceRestricted { ref directive, .. } if directive == "include"),
        "expected YaraRuleSourceRestricted{{directive=include}}, got {err:?}"
    );
}
