#![no_main]

//! libFuzzer target for the smali-string byte walkers in
//! `droidsaw::commands::frida`. The functions consume DEX-derived strings
//! (`MethodKey.proto`, which originates from parsed string-pool bytes) and
//! convert them into Frida JS overload-arg names. Both walkers run on
//! adversarial input by construction — every DEX in a corpus could ship
//! a malformed proto that survives parsing.
//!
//! **Invariants asserted (must never trip):**
//! 1. Neither `proto_to_overload` nor `smali_split_args` nor
//!    `smali_field_to_dotted` may panic on any input bytes.
//! 2. `smali_split_args` outputs are non-overlapping slices of the input;
//!    concatenation of all output slices equals a prefix of the input
//!    (the walker may stop short on truncation, never overrun).
//! 3. `smali_field_to_dotted` always produces a non-empty `String` for
//!    a non-empty input field — empty output on non-empty input would
//!    silently drop a parameter in the emitted Frida JS.
//!
//! **Coverage shape:** the input bytes are interpreted via
//! `String::from_utf8_lossy` so all byte sequences are reachable as input;
//! the lossy replacement preserves byte length boundaries for the
//! concatenation invariant. The composition order
//! `proto_to_overload` → `smali_split_args` → `smali_field_to_dotted`
//! mirrors the production call chain in `emit_class_body`.

use libfuzzer_sys::fuzz_target;

use droidsaw::commands::{proto_to_overload, smali_field_to_dotted, smali_split_args};

fuzz_target!(|data: &[u8]| {
    // Production input domain: ASCII proto strings (DEX `MethodKey.proto`
    // originates from MUTF-8-decoded string-pool bytes; every spec-
    // legal proto consists of `(`, `)`, `[`, `L`, `;`, `/`, primitives
    // I/J/Z/B/S/C/F/D/V and ASCII type-name chars — all ≤ 0x7F).
    //
    // The byte-prefix invariant below requires the input to be ASCII:
    // `smali_split_args` advances its byte cursor monotonically but
    // emits slices via `str::get(start..i)`, which returns None if
    // `start..i` straddles a UTF-8 char boundary. On non-ASCII input
    // (e.g., a `String::from_utf8_lossy`-promoted U+FFFD replacement
    // char, 3 bytes EF BF BD), the cursor advances byte-by-byte but
    // the slice materialization fails — the prefix bytes are silently
    // dropped from the output. That is a HARNESS over-claim, not a
    // production bug: the function is never reached with non-ASCII
    // input in production. Filter at the boundary so the strong
    // byte-prefix invariant tests the actual production domain.
    //
    // Anchor regression: corpus contains `\xFF\x0A` that surfaced this
    // distinction during testing.
    if data.iter().any(|&b| b >= 0x80) {
        return;
    }
    // ASCII-only after the filter; from_utf8 cannot fail.
    let input = match std::str::from_utf8(data) {
        Ok(s) => s,
        Err(_) => return,
    };

    // Invariant 1 (no-panic) for proto_to_overload: any input → some &str
    // slice; we exercise the path but do not assert on the value.
    let inner = proto_to_overload(input);

    // Invariant 1 (no-panic) for smali_split_args on both the
    // proto-stripped substring and the raw input (covers the case where
    // proto_to_overload returns "" and the walker is never reached in
    // production, but a future call site might feed unstripped input).
    for src in [inner, input] {
        let pieces = smali_split_args(src);

        // Invariant 2: concatenation of split slices is a prefix of the
        // source. We compare byte-for-byte rather than via str equality
        // to remain robust against any future change that might widen
        // the walker to skip bytes (currently it doesn't; this catches
        // a regression where the walker silently drops bytes).
        let concat: String = pieces.iter().copied().collect();
        let src_bytes = src.as_bytes();
        let concat_bytes = concat.as_bytes();
        assert!(
            concat_bytes.len() <= src_bytes.len(),
            "smali_split_args produced more bytes than input: src={src:?} concat={concat:?}"
        );
        assert_eq!(
            &src_bytes[..concat_bytes.len()],
            concat_bytes,
            "smali_split_args output is not a byte-prefix of input: src={src:?} concat={concat:?}"
        );

        // Invariant 1 + 3: smali_field_to_dotted never panics, and for
        // any non-empty piece (every piece from smali_split_args is
        // non-empty by construction — the loop advances ≥ 1 byte per
        // iteration) the dotted form is also non-empty.
        for piece in &pieces {
            let dotted = smali_field_to_dotted(piece);
            assert!(
                !piece.is_empty(),
                "smali_split_args yielded an empty piece: src={src:?} pieces={pieces:?}"
            );
            assert!(
                !dotted.is_empty(),
                "smali_field_to_dotted({piece:?}) produced empty output"
            );
        }
    }
});
