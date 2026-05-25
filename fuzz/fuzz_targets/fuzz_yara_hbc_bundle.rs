#![no_main]

//! Invariant 1 (panic-freedom): feeding adversarial bytes through the
//! bundle-aware YARA scan path (`HbcFile::parse → string_count ×
//! string_as_str_or_empty(i) → scan_bytes`) never panics.
//!
//! Invariant 2 (structural — match count bounded by rule count): every call
//! to `scan_bytes_with_scanner` returns at most `RULE_COUNT` match entries
//! (one per rule in the compiled set). A higher count indicates that
//! `scan_bytes_with_scanner` is producing duplicate or phantom match entries
//! from the yara-x result set.
//!
//! Invariant 3 (structural — match target echo + non-empty rule id): every
//! match's `target` equals the string we handed to `scan_bytes_with_scanner`
//! and every `rule` identifier is non-empty.
//!
//! The individual parser and scanner surfaces are covered by their own fuzz
//! targets. What this target exercises is the **composition**: passing a
//! parsed `HbcFile`'s per-string output into `scan_bytes`.

use libfuzzer_sys::fuzz_target;

use droidsaw_apk::yara_scan::{compile_rules_str, scan_bytes_with_scanner, Scanner};
use droidsaw_hermes::parser::HbcFile;

/// A trivial credential-shaped rule pair. Compiled once via
/// `OnceLock` to amortize the ~ms compile cost across millions of fuzz
/// inputs. Two rules so we exercise multi-rule scan-result aggregation
/// (matches the corpus-side bundled-rule scan shape) without paying the
/// full bundled-ruleset compile cost in the fuzz hot loop.
fn rules() -> &'static droidsaw_apk::yara_scan::Rules {
    use std::sync::OnceLock;
    static CELL: OnceLock<droidsaw_apk::yara_scan::Rules> = OnceLock::new();
    CELL.get_or_init(|| {
        compile_rules_str(&[(
            "fuzz",
            r#"
rule cred_prefix {
    meta:
        category = "credential"
    strings:
        $a = "sk-"
        $b = "key-"
        $c = "AKIA"
    condition:
        any of them
}
rule generic_secret {
    meta:
        category = "credential"
    strings:
        $a = "BEGIN PRIVATE KEY"
        $b = "ssh-rsa"
    condition:
        any of them
}
"#,
        )])
        .expect("static fuzz rules must compile")
    })
}

fuzz_target!(|data: &[u8]| {
    // Step 1: parse. On error, exit cleanly (matches the production
    // graceful-fallback path in `commands::yara::scan_hbc_per_string`).
    let Ok(hbc) = HbcFile::parse(data, None) else {
        return;
    };

    // Step 2: per-string YARA scan. Mirrors the production loop in
    // `commands::yara::scan_hbc_per_string`. The hermes parser bounds
    // `string_count` to a sane max during parse, but we belt-and-brace
    // a soft cap here to cap fuzz iteration cost — adversarial input
    // could legitimately declare a high string_count and we don't want
    // a single iteration to exceed the libFuzzer timeout.
    const SOFT_STRING_CAP: u32 = 100_000;
    let cap = hbc.string_count.min(SOFT_STRING_CAP);

    let r = rules();
    // Construct one Scanner per fuzz input and reuse across every
    // string-table entry (mirrors the production
    // `commands::yara::scan_hbc_per_string` shape post-H1 fix). yara-x's
    // Scanner is designed to be reused; per-iteration construction was
    // the slow-unit amplifier previously observed on adversarial inputs.
    // With reuse, the slow-unit canary should disappear.
    // Number of rules in the compiled set (keep in sync with `rules()`).
    const RULE_COUNT: usize = 2;

    let mut scanner = Scanner::new(r);
    for i in 0..cap {
        let s = hbc.string_as_str_or_empty(i);
        if s.is_empty() {
            continue;
        }
        let target = format!("hermes-string:fuzz:{}", i);
        let matches = scan_bytes_with_scanner(&mut scanner, &target, s.as_bytes());

        // Invariant 2: match count bounded by rule count.
        assert!(
            matches.len() <= RULE_COUNT,
            "scan_bytes_with_scanner returned {} matches for {RULE_COUNT} rules",
            matches.len(),
        );

        // Invariant 3: target echo + non-empty rule id.
        for m in &matches {
            assert_eq!(
                m.target, target,
                "scan_bytes_with_scanner must echo the target it was given"
            );
            assert!(!m.rule.is_empty(), "rule identifier must be non-empty");
        }
    }
});
