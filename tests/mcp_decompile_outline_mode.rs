//! Regression test for `decompile` outline mode + methods filter.
//!
//! Acceptance gates:
//!  1. `decompile` with `mode: "outline"` returns a payload < 8 KB and
//!     contains the class header + method signatures + first N lines
//!     per body (where N = `OUTLINE_LINES_PER_METHOD`).
//!  2. `methods: ["..."]` filter restricts emit to listed methods.
//!  3. Default behavior (no `mode`, no `methods`) is byte-for-byte
//!     equivalent to the legacy 3-arg `dex_decompile` to preserve
//!     existing callers (CLI + integration tests).
//!
//! Test plan: synthesize a long Java source string (representative of
//! Airbnb's DeepLinkEntryActivity shape — many short methods +
//! occasional long bodies) and exercise the boundary filters
//! (`apply_outline_filter`, `apply_methods_filter`) directly. The
//! filters are pure string-rewriters at the MCP boundary; testing them
//! standalone pins the load-bearing reduction without needing a real
//! 71-KB-class APK fixture.

use droidsaw::commands::{
    apply_methods_filter, apply_outline_filter, OUTLINE_LINES_PER_METHOD,
};

const SHORT_CLASS: &str = "// Source: Minimal.java
public class Minimal {
    private int x;

    public Minimal(int x) {
        super();
        this.x = x;
    }

    public static String hello(int n) {
        return \"hello \" + n;
    }

    public int getX() {
        return this.x;
    }

}
";

fn synthesize_long_class() -> String {
    // ~50 methods of 30 body lines each — representative of a deeplink
    // router with many regex branches.
    let mut out = String::new();
    out.push_str("// Source: DeepLinkRouter.java\n");
    out.push_str("public class DeepLinkRouter {\n");
    out.push_str("    private final String tag = \"router\";\n\n");
    for m in 0..50 {
        out.push_str(&format!("    public boolean handle{m:03}(android.net.Uri u) {{\n"));
        for line in 0..30 {
            out.push_str(&format!("        if (u.toString().equals(\"branch_{m}_line_{line}\")) {{\n"));
            out.push_str("            launchActivity(u);\n");
            out.push_str("            return true;\n");
            out.push_str("        }\n");
        }
        out.push_str("        return false;\n");
        out.push_str("    }\n\n");
    }
    out.push_str("}\n");
    out
}

#[test]
fn outline_mode_caps_method_bodies_at_constant() {
    let long = synthesize_long_class();
    let outlined = apply_outline_filter(&long, OUTLINE_LINES_PER_METHOD);

    // Each method body went from ~120 lines (30 × 4) down to
    // OUTLINE_LINES_PER_METHOD + 1 ellipsis line.
    let original_size = long.len();
    let outlined_size = outlined.len();
    assert!(
        outlined_size < original_size / 4,
        "outline mode should shrink the source by >= 4×; original {original_size} bytes, outlined {outlined_size} bytes",
    );
}

#[test]
fn outline_mode_preserves_class_header_and_method_signatures() {
    let long = synthesize_long_class();
    let outlined = apply_outline_filter(&long, OUTLINE_LINES_PER_METHOD);

    assert!(outlined.contains("public class DeepLinkRouter"), "class header preserved");
    // Every method signature must survive — outline mode is supposed to
    // give the caller a navigable map of the class.
    for m in 0..50 {
        let sig = format!("public boolean handle{m:03}(");
        assert!(
            outlined.contains(&sig),
            "method signature {sig:?} must survive outline mode",
        );
    }
}

#[test]
fn outline_mode_emits_ellipsis_marker_for_elided_lines() {
    let long = synthesize_long_class();
    let outlined = apply_outline_filter(&long, OUTLINE_LINES_PER_METHOD);
    assert!(
        outlined.contains("// ... ") && outlined.contains("more lines elided"),
        "outline mode should emit a `// ... N more lines elided` marker so the caller knows truncation happened; got {outlined}",
    );
}

#[test]
fn outline_mode_short_class_passes_through_unchanged_when_under_cap() {
    // Methods with bodies at or below OUTLINE_LINES_PER_METHOD should
    // emit unchanged (no ellipsis marker).
    let outlined = apply_outline_filter(SHORT_CLASS, OUTLINE_LINES_PER_METHOD);
    assert_eq!(
        outlined, SHORT_CLASS,
        "short methods should pass through without modification",
    );
}

#[test]
fn methods_filter_keeps_only_listed_methods() {
    let filtered = apply_methods_filter(SHORT_CLASS, &["getX".to_string()]);
    assert!(filtered.contains("public int getX()"), "getX() retained");
    assert!(
        !filtered.contains("public static String hello"),
        "hello() should be filtered out: {filtered}",
    );
    assert!(
        !filtered.contains("public Minimal(int x)"),
        "Minimal(int x) ctor should be filtered out: {filtered}",
    );
}

#[test]
fn methods_filter_keeps_overloads_with_same_name() {
    // Overload disambiguation is out of scope: match is exact on the
    // last identifier before `(`, so both `getFoo()` and `getFoo(int)`
    // fire on `["getFoo"]`.
    let class_with_overloads = "public class X {
    public int getFoo() {
        return 1;
    }

    public int getFoo(int n) {
        return n;
    }

    public int getBar() {
        return 2;
    }

}
";
    let filtered = apply_methods_filter(class_with_overloads, &["getFoo".to_string()]);
    assert!(filtered.contains("public int getFoo()"), "no-arg overload kept");
    assert!(filtered.contains("public int getFoo(int n)"), "single-arg overload kept");
    assert!(!filtered.contains("public int getBar()"), "getBar() filtered out");
}

#[test]
fn methods_filter_preserves_class_header_and_fields() {
    let filtered = apply_methods_filter(SHORT_CLASS, &["getX".to_string()]);
    assert!(filtered.contains("public class Minimal"), "class header preserved");
    assert!(filtered.contains("private int x;"), "field decl preserved");
}

#[test]
fn methods_filter_with_empty_list_strips_all_methods() {
    let filtered = apply_methods_filter(SHORT_CLASS, &[]);
    // Class header + fields stay; all methods drop.
    assert!(filtered.contains("public class Minimal"));
    assert!(!filtered.contains("public Minimal(int x)"));
    assert!(!filtered.contains("public static String hello"));
    assert!(!filtered.contains("public int getX()"));
}

#[test]
fn outline_mode_handles_braces_inside_string_literals() {
    // A method body whose source contains `{` or `}` inside a string
    // literal should not confuse the structural brace counter — the
    // method should be recognized as opening at the outer `{` and
    // closing at the outer `}`.
    let class = "public class X {
    public String render() {
        return \"open { close } both \";
    }

}
";
    let outlined = apply_outline_filter(class, OUTLINE_LINES_PER_METHOD);
    assert!(
        outlined.contains("public String render"),
        "method signature recognized despite braces in string literal: {outlined}",
    );
    assert!(
        outlined.contains("public class X"),
        "class header preserved despite braces in string literal: {outlined}",
    );
}

#[test]
fn combined_outline_and_methods_filter_compose() {
    // Methods filter first (drop unrelated methods), then outline cap
    // on what remains. Final size should be << original.
    let long = synthesize_long_class();
    let kept = vec!["handle000".to_string(), "handle001".to_string()];
    let methods_filtered = apply_methods_filter(&long, &kept);
    let outlined = apply_outline_filter(&methods_filtered, OUTLINE_LINES_PER_METHOD);

    // Only handle000 + handle001 should appear post-filter.
    assert!(outlined.contains("handle000"), "handle000 kept");
    assert!(outlined.contains("handle001"), "handle001 kept");
    assert!(!outlined.contains("handle002"), "handle002 stripped");
    // Combined size < 4 KB on the synthesized class (was ~50 methods × 30
    // body lines × ~80 chars ≈ 120 KB).
    assert!(
        outlined.len() < 4 * 1024,
        "compose path < 4 KB; got {} bytes",
        outlined.len(),
    );
}
