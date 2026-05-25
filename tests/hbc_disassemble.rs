//! Integration tests for `droidsaw hbc disassemble`.
//!
//! Acceptance gates:
//!
//! 1. Output is deterministic (run twice → byte-identical).
//! 2. Byte-identical reproduction against a checked-in golden for one v96 HBC
//!    (the ratchet that catches future format / decoder drift).
//! 3. Random / malformed bytes surface a typed `Err` rather than panicking
//!    (the fuzz-smoke gate; libFuzzer pass lives in droidsaw-hermes/fuzz).
//! 4. Empty / zero-function HBC produces empty output without error.
//!
//! The fixture is the v96 adversarial seed under
//! `droidsaw-hermes/fuzz/seeds/fuzz_emit_roundtrip_hbc/`. It's small (291 B),
//! has 3 function-table entries, and exercises both the happy decode path
//! (function 0 has a real bytecode body) and the bounds-overflow handling
//! (functions 1 and 2 have offsets past EOF — the disassembler should emit a
//! `; function-body bounds exceed file size` comment and continue).

use std::path::PathBuf;

use droidsaw::commands::hbc_disassemble;

fn fixture_v96() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace parent")
        .join("droidsaw-hermes/fuzz/seeds/fuzz_emit_roundtrip_hbc/fuzz_adversarial_v96.hbc")
}

fn fixture_v96_minimal() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace parent")
        .join("droidsaw-hermes/fuzz/seeds/fuzz_emit_roundtrip_hbc/minimal_v96.hbc")
}

fn golden_v96() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/hbc_disassemble/fuzz_adversarial_v96.golden.txt")
}

fn run_disassemble(path: &std::path::Path) -> Vec<u8> {
    let mut sink: Vec<u8> = Vec::new();
    hbc_disassemble(path, &mut sink).expect("hbc_disassemble must succeed on a parseable HBC");
    sink
}

#[test]
fn deterministic_output_v96_adversarial() {
    let path = fixture_v96();
    assert!(path.exists(), "fixture missing: {}", path.display());

    let a = run_disassemble(&path);
    let b = run_disassemble(&path);
    assert_eq!(a, b, "two runs on the same input must produce byte-identical output");
}

#[test]
fn matches_golden_v96_adversarial() {
    let path = fixture_v96();
    let golden_path = golden_v96();
    assert!(golden_path.exists(), "golden missing: {}", golden_path.display());

    let actual = run_disassemble(&path);
    let expected = std::fs::read(&golden_path).expect("golden readable");
    if actual != expected {
        let actual_str = String::from_utf8_lossy(&actual);
        let expected_str = String::from_utf8_lossy(&expected);
        panic!(
            "disassembly drifted from golden.\n--- expected ({} bytes) ---\n{}\n--- actual ({} bytes) ---\n{}",
            expected.len(),
            expected_str,
            actual.len(),
            actual_str,
        );
    }
}

#[test]
fn empty_hbc_emits_no_function_lines() {
    // The minimal_v96.hbc fixture has 0 functions. Empty function loop ⇒ empty
    // output. No error, no panic.
    let path = fixture_v96_minimal();
    assert!(path.exists(), "fixture missing: {}", path.display());

    let out = run_disassemble(&path);
    assert!(out.is_empty(), "0-function HBC should produce empty output; got {out:?}");
}

#[test]
fn unrecognized_magic_returns_typed_err_not_panic() {
    // The fuzz-smoke gate. Random / malformed bytes must produce a typed
    // `Err` from CrossLayerContext::parse, never a panic. libFuzzer-driven
    // coverage of the parse + decode paths lives in droidsaw-hermes/fuzz;
    // this is the integration-side spot-check.
    let tmp = std::env::temp_dir().join("droidsaw-hbc-disassemble-garbage.bin");
    std::fs::write(&tmp, b"GARBAGE\x00\x01\x02\x03\x04\x05\x06\x07").expect("temp write");

    let mut sink: Vec<u8> = Vec::new();
    let err = hbc_disassemble(&tmp, &mut sink)
        .expect_err("garbage bytes must surface as Err, not panic");

    // Whatever the typed error string is, it must mention the unrecognized
    // input (parse layer) rather than a panic message.
    let msg = format!("{err:#}").to_lowercase();
    assert!(
        msg.contains("unrecognized input") || msg.contains("hermes"),
        "garbage input should produce a parse-layer typed error; got {msg:?}"
    );

    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn truncated_header_returns_typed_err_not_panic() {
    // 32 bytes of plausible-looking magic followed by zero padding — short
    // enough to fail the parser's section-bounds check. The disassemble path
    // should propagate a typed Err.
    let tmp = std::env::temp_dir().join("droidsaw-hbc-disassemble-truncated.hbc");
    let mut buf = vec![0xC6, 0x1F, 0xBC, 0x03, 0xC1, 0x03, 0x19, 0x1F]; // hermes magic
    buf.resize(64, 0);
    std::fs::write(&tmp, &buf).expect("temp write");

    let mut sink: Vec<u8> = Vec::new();
    let res = hbc_disassemble(&tmp, &mut sink);
    assert!(res.is_err(), "truncated HBC must error, not panic; got Ok with {} bytes", sink.len());

    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn output_has_only_function_headers_or_decoded_lines_or_comments() {
    // Format gauge: every non-empty line is one of
    //   - a function header (`function N ...`)
    //   - an instruction line (numeric pc + opname)
    //   - a comment line (starts with `;`)
    // Catches accidental ANSI / control-char emission and other format drift
    // that wouldn't touch the golden but would still break a downstream
    // line-oriented diff oracle.
    let path = fixture_v96();
    let out = run_disassemble(&path);
    let text = std::str::from_utf8(&out).expect("disassembly must be valid UTF-8");

    for (lineno, line) in text.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        // No ANSI escape (\x1b) — disassembly output forbids color.
        assert!(
            !line.contains('\x1b'),
            "line {} contains ANSI escape: {line:?}",
            lineno + 1,
        );
        // No tab — spec uses single-space separators.
        assert!(
            !line.contains('\t'),
            "line {} contains tab character: {line:?}",
            lineno + 1,
        );
        let first = line.split_whitespace().next().unwrap_or("");
        let header = line.starts_with("function ");
        let comment = line.starts_with(';');
        let pc_first = first.parse::<u32>().is_ok();
        assert!(
            header || comment || pc_first,
            "line {} is neither a function header, instruction, nor comment: {line:?}",
            lineno + 1,
        );
    }
}
