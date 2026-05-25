#![no_main]
#![cfg(feature = "mcp")]

//! `tool_class` name-dispatch fuzz target.
//!
//! **Invariant:** `droidsaw::mcp::tool_class(name)` must always return one of
//! the five `McpToolClass` variants and never panic, regardless of the input
//! string. The function is a string-match cascade with a `_ => ManagesState`
//! default arm; this target catches any future regression where a
//! partial-string-comparison shortcut leaks or a new arm introduces a panic
//! path.
//!
//! **Why separate from `fuzz_mcp_tool_args`:** the dispatch surface is tiny
//! and isolated — it takes only `&str` and returns an enum. A dedicated target
//! keeps the corpus small and the coverage signal clean.
//!
//! **Input:** raw bytes. Non-UTF-8 bytes are converted lossy so the function
//! still receives a valid `&str` (consistent with how rmcp would pass a tool
//! name arriving over the wire after JSON string parsing). The `unwrap_or`
//! fallback is safe: `from_utf8` only fails on invalid byte sequences; the
//! empty-string fallback hits the `_ => ManagesState` default arm, which is
//! the most-restricted outcome and equally interesting as a coverage point.

use libfuzzer_sys::fuzz_target;

use droidsaw::mcp::{tool_class, McpToolClass};

fuzz_target!(|data: &[u8]| {
    // Convert to valid UTF-8. Non-UTF-8 bytes use empty-string fallback
    // (see module doc above). The production rmcp path delivers valid
    // UTF-8 JSON strings; lossy conversion is safe here — we are testing
    // the match-cascade, not the UTF-8 decoder.
    let name = std::str::from_utf8(data).unwrap_or("");

    // INVARIANT: always returns one of the five variants, never panics.
    // The match arms cover all known tool names; the wildcard default
    // arm is the fail-closed guard. libfuzzer catches any panic.
    let class = tool_class(name);

    // Belt-and-suspenders: assert the returned value is actually one of the
    // five known variants. This catches hypothetical future match arms that
    // somehow produce an out-of-range discriminant (not possible in safe
    // Rust today, but the assert documents the expected value space).
    debug_assert!(
        matches!(
            class,
            McpToolClass::ReadOnly
                | McpToolClass::WritesTempfile
                | McpToolClass::WritesCallerPath
                | McpToolClass::SpawnsSubprocess
                | McpToolClass::ManagesState
        ),
        "tool_class returned an unexpected variant"
    );

    // Suppress unused-variable warning while keeping the computed value
    // visible in sanitizer stack frames.
    let _ = class;
});
