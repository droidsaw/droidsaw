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
//! The disassembly fixture is a two-function v96 HBC built in-test by
//! [`build_v96_one_valid_one_oob_overflow`]: function 0 is valid (a single
//! `Ret` body inside the bytecode region) and function 1 is OOB-overflow (its
//! `overflowed` flag is set but the composed large-header offset is far past
//! `buf.len()`). The parser recovers from the OOB-overflow function — marking
//! it Unrecognized and exposing the finding — and parses function 0 normally.
//! The disassembler must therefore decode function 0 and render an honest
//! `;`-comment Unrecognized marker for function 1, never decoding it at the
//! attacker-controllable fallback offset.
//!
//! The builder looks up the v96 `Ret` opcode byte + instruction size at test
//! time (mirroring the hermes-side builder), so the fixture is robust to v96
//! opcode-table renumbering — which is why it is built in-test rather than
//! checked in as a byte-frozen `.bin`.
//!
//! A separate `multiply_malformed_v96_fixture_is_rejected_with_typed_err` test
//! retains the pre-existing multiply-malformed v96 seed and asserts it is
//! correctly *rejected* with the typed `FunctionBodyOutOfBytecodeRegion` parse
//! Err — preserving the adversarial-reject coverage.

use std::path::PathBuf;

use droidsaw::commands::hbc_disassemble;

/// The pre-existing multiply-malformed v96 seed. Function 0 trips the
/// OOB-overflow class (recover-and-marked Unrecognized), but function 1 trips
/// `FunctionBodyOutOfBytecodeRegion` (a class the parser hard-rejects), so the
/// whole parse correctly fails. Retained as a reject-assertion subject.
fn fixture_v96_multiply_malformed() -> PathBuf {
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
        .join("tests/fixtures/hbc_disassemble/one_valid_one_oob_overflow_v96.golden.txt")
}

/// Build a v96 HBC blob with TWO functions: f0 valid (small-header, body
/// inside the bytecode region, a single `Ret` instruction) and f1 OOB-overflow
/// (overflow flag set, `info_offset` so large that the composed `large_off` is
/// far past `buf.len()`). Mirrors the hermes-side acceptance builder so the
/// disassembler is tested against precisely the shape the parser recovers
/// from. The body's `Ret` opcode byte + width are resolved from the v96
/// opcode tables at build time so the fixture survives a table renumbering.
fn build_v96_one_valid_one_oob_overflow() -> Vec<u8> {
    let names = droidsaw_hermes::opcodes::get_version_names(96).expect("v96 names");
    let (sizes, _, _) = droidsaw_hermes::opcodes::get_version_tables(96).expect("v96 sizes");
    let ret_idx = names
        .iter()
        .position(|&n| n == "Ret")
        .expect("v96 table has Ret") as u8;
    let ret_size = usize::from(sizes[usize::from(ret_idx)]);
    assert!(ret_size >= 1, "Ret instruction size includes the opcode byte");

    // Layout: 128B Header + 2×16B FunctionHeaders = bytecode region begins at
    // 160. f0 body lands at 160.
    let f0_offset: u32 = 160;
    let f0_size: u32 = ret_size as u32;
    let body_end = 160usize + ret_size;
    let mut buf = vec![0u8; body_end];

    // Magic + version 96.
    buf[0..8].copy_from_slice(&0x1F19_03C1_03BC_1FC6u64.to_le_bytes());
    buf[8..12].copy_from_slice(&96u32.to_le_bytes());
    buf[32..36].copy_from_slice(&(body_end as u32).to_le_bytes());
    // function_count @40 = 2.
    buf[40..44].copy_from_slice(&2u32.to_le_bytes());

    // f0 SmallFuncHeader @128: offset (bits 0..25) = 160, byte_size
    // (bits 32..47) = ret_size, flags @byte 15 = 0.
    let f0_word0 = f0_offset & 0x01FF_FFFF;
    buf[128..132].copy_from_slice(&f0_word0.to_le_bytes());
    let f0_word1 = f0_size & 0x7FFF;
    buf[132..136].copy_from_slice(&f0_word1.to_le_bytes());
    // byte 143 (entry[15]) flags = 0 (no overflow).

    // f1 SmallFuncHeader @144: info_offset (bits 64..89, word 2 low 25 bits)
    // = 256 → large_off = 256<<16 = 16_777_216 ≫ buf.len(); flags @byte 15
    // (absolute 144+15 = 159) bit 5 set = overflowed.
    buf[144 + 8..144 + 12].copy_from_slice(&256u32.to_le_bytes());
    buf[159] = 0x20;

    // f0 body @160: a single `Ret` instruction (opcode byte + zeroed operands
    // of width ret_size-1). Zeros are a valid Reg8 operand.
    buf[160] = ret_idx;

    buf
}

/// Write the in-test fixture to a per-test temp path so `hbc_disassemble`
/// (which takes a path) can consume it.
fn write_fixture(name: &str) -> PathBuf {
    let bytes = build_v96_one_valid_one_oob_overflow();
    let path = std::env::temp_dir().join(format!("droidsaw-hbc-disasm-{name}.hbc"));
    std::fs::write(&path, &bytes).expect("temp fixture write");
    path
}

fn run_disassemble(path: &std::path::Path) -> Vec<u8> {
    let mut sink: Vec<u8> = Vec::new();
    hbc_disassemble(path, &mut sink).expect("hbc_disassemble must succeed on a parseable HBC");
    sink
}

#[test]
fn deterministic_output_v96_adversarial() {
    let path = write_fixture("deterministic");

    let a = run_disassemble(&path);
    let b = run_disassemble(&path);
    assert_eq!(a, b, "two runs on the same input must produce byte-identical output");

    let _ = std::fs::remove_file(&path);
}

#[test]
fn matches_golden_v96_adversarial() {
    let path = write_fixture("golden");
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

    let _ = std::fs::remove_file(&path);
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
    //   - a comment line (starts with `;`, including the Unrecognized marker)
    // Catches accidental ANSI / control-char emission and other format drift
    // that wouldn't touch the golden but would still break a downstream
    // line-oriented diff oracle.
    let path = write_fixture("shape");
    let out = run_disassemble(&path);
    let text = std::str::from_utf8(&out).expect("disassembly must be valid UTF-8");

    let mut saw_marker = false;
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
        if line.starts_with("; unrecognized") {
            saw_marker = true;
        }
    }
    // Positive assertion: the Unrecognized marker is emitted as a `;`-comment,
    // which the grammar above already accepts — so the extension is a presence
    // check, not a grammar relaxation.
    assert!(
        saw_marker,
        "expected an Unrecognized `;`-comment marker line in:\n{text}"
    );

    let _ = std::fs::remove_file(&path);
}

#[test]
fn unrecognized_function_renders_marker_not_decoded_instructions() {
    // Negative control / honesty proof. The OOB-overflow function (f1) must
    // appear as the Unrecognized marker under its header — and NOT as decoded
    // instructions at a wrong (attacker-controllable) offset.
    let path = write_fixture("negctrl");
    let out = run_disassemble(&path);
    let text = std::str::from_utf8(&out).expect("disassembly must be valid UTF-8");

    let lines: Vec<&str> = text.lines().collect();

    // Find both function headers.
    let f0_hdr = lines
        .iter()
        .position(|l| l.starts_with("function 0 "))
        .expect("function 0 header present");
    let f1_hdr = lines
        .iter()
        .position(|l| l.starts_with("function 1 "))
        .expect("function 1 header present");
    assert!(f1_hdr > f0_hdr, "function 1 header must follow function 0");

    // The valid function (f0) must decode to at least one instruction line
    // (a numeric-pc line) between its header and f1's header.
    let f0_body = &lines[f0_hdr + 1..f1_hdr];
    let f0_has_instruction = f0_body.iter().any(|l| {
        l.split_whitespace()
            .next()
            .is_some_and(|tok| tok.parse::<u32>().is_ok())
    });
    assert!(
        f0_has_instruction,
        "valid function 0 must disassemble to instruction lines; body was:\n{f0_body:?}"
    );

    // Everything from f1's header onward.
    let f1_section = &lines[f1_hdr + 1..];

    // f1 must carry the Unrecognized marker and must NOT carry any
    // instruction line (no wrong-offset decode anywhere after its header).
    let f1_marker = f1_section
        .iter()
        .any(|l| l.starts_with("; unrecognized"));
    assert!(
        f1_marker,
        "function 1 (OOB-overflow) must render the Unrecognized marker; section was:\n{f1_section:?}"
    );
    let f1_decoded = f1_section.iter().any(|l| {
        l.split_whitespace()
            .next()
            .is_some_and(|tok| tok.parse::<u32>().is_ok())
    });
    assert!(
        !f1_decoded,
        "Unrecognized function 1 must NOT be decoded into instruction lines; section was:\n{f1_section:?}"
    );

    let _ = std::fs::remove_file(&path);
}

#[test]
fn multiply_malformed_v96_fixture_is_rejected_with_typed_err() {
    // The pre-existing multiply-malformed seed: function 0 is OOB-overflow
    // (which the parser would recover-and-mark on its own), but function 1
    // declares a body outside the (degenerate-empty) bytecode region, which
    // the parser deliberately hard-rejects. The whole parse must therefore
    // fail with the typed `FunctionBodyOutOfBytecodeRegion` Err — preserving
    // the adversarial-reject coverage. This is the honest outcome for this
    // fixture under the landed parse contract; rendering a marker for it would
    // require trusting a region the parser refused to trust.
    let path = fixture_v96_multiply_malformed();
    assert!(path.exists(), "fixture missing: {}", path.display());

    let mut sink: Vec<u8> = Vec::new();
    let err = hbc_disassemble(&path, &mut sink)
        .expect_err("multiply-malformed fixture must be rejected, not disassembled");

    let msg = format!("{err:#}");
    assert!(
        msg.contains("outside bytecode region"),
        "expected a FunctionBodyOutOfBytecodeRegion typed Err; got {msg:?}"
    );
    // Nothing should have been written before the parse failed.
    assert!(
        sink.is_empty(),
        "no disassembly should be emitted for a rejected parse; got {} bytes",
        sink.len()
    );
}
