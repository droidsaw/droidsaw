#![no_main]
#![cfg(feature = "mcp")]

//! MCP tool-arg deserialization + dispatch fuzz target.
//!
//! **Invariant:** for each sampled `DroidsawServer` tool method, deserializing
//! adversarial JSON into the method's `Parameters<T>` struct and dispatching
//! the call must never panic and must never produce a sanitizer hit. The call
//! must return either `Ok(CallToolResult)` or a typed `McpError`.
//!
//! **Design:**
//! Fuzz input is a JSON byte slice. If the bytes are not valid JSON, we return
//! immediately — we are fuzzing the typed-arg deserialization and dispatch
//! surface, not rmcp's JSON-RPC envelope parser.
//!
//! One tool per `McpToolClass` is sampled:
//!
//! | Class               | Tool          | Params struct         |
//! |---------------------|---------------|-----------------------|
//! | `ReadOnly`          | `strings`     | `StringsParams`       |
//! | `WritesTempfile`    | `load`        | `LoadFileParams`      |
//! | `WritesCallerPath`  | `corpus_ingest` | `CorpusIngestParams` |
//! | `SpawnsSubprocess`  | `apk_yara`    | `YaraParams`          |
//! | `ManagesState`      | `triage`      | `TriageParams`        |
//!
//! All five are run against the **same** fuzz input per iteration. Each
//! deserialization attempt is independent (the fuzz input may deserialize
//! validly into some structs and not others). This maximises coverage per
//! byte without requiring the input to conform to a single schema shape.
//!
//! **No-state design:** `DroidsawServer::new()` starts with an empty context
//! (`state = None`). Tools that call `with_ctx` return a typed
//! `McpError::invalid_params("no file loaded")` immediately — the full
//! deserialisation + enforce_tool_class path still runs, which is the surface
//! we are covering. No real file I/O occurs.
//!
//! **Concurrency policy:** `DroidsawServer::new()` uses
//! `McpToolClass::default_allowed()` which permits `ReadOnly` and
//! `WritesTempfile`. The remaining classes (`WritesCallerPath`,
//! `SpawnsSubprocess`, `ManagesState`) are denied by default and return a typed
//! `ToolClassDenied` McpError after deserialization — still exercising the
//! full deserialization path, which is what we want.
//!

use libfuzzer_sys::fuzz_target;

use droidsaw::mcp::{
    AuditFullParams, CorpusIngestParams, DroidsawServer, LoadFileParams, StringsParams,
    TriageParams, YaraParams,
};

/// Cap on the tokio runtime build cost. The runtime is created inside
/// `fuzz_target!` so each iteration gets a fresh server + runtime. The
/// current_thread runtime is adequate: all tool methods are `async fn` but
/// none spawn background tasks that outlive the call.
///
/// NOTE: `DroidsawServer::new()` is `!Send` because the `Arc<Mutex<Option<
/// CrossLayerContext>>>` guard holds a `MutexGuard` across `.await` in some
/// paths. `current_thread` satisfies the runtime requirement without
/// needing `Send`.
fn run_async<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime build failed")
        .block_on(f)
}

fuzz_target!(|data: &[u8]| {
    // Gate: require valid JSON. Non-JSON bytes exit early — we fuzz the
    // typed-arg surface, not JSON parsing. The `serde_json::Value` parse
    // is cheap and confirms the fuzz input is syntactically a JSON value
    // before we attempt typed deserialization.
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(data) else {
        return;
    };

    // Reconstruct raw bytes from the normalised value so each tool's
    // `serde_json::from_value` call works from the same canonical form.
    // This avoids re-parsing `data` five times and lets the normalised
    // value surface edge cases (e.g. numbers coerced to f64) consistently.
    let Ok(canonical) = serde_json::to_vec(&value) else {
        return;
    };

    let server = DroidsawServer::new();

    // ── ReadOnly: strings ────────────────────────────────────────────────
    // StringsParams has all-optional fields; nearly any JSON object
    // deserializes successfully. Exercises the strings search + layer-filter
    // validation path. Returns "no file loaded" typed error.
    if let Ok(params) = serde_json::from_slice::<StringsParams>(&canonical) {
        let p = rmcp::handler::server::wrapper::Parameters(params);
        let _r = run_async(server.strings(p));
    }

    // ── WritesTempfile: load ─────────────────────────────────────────────
    // LoadFileParams has one required field (`path: String`). Exercises the
    // `is_allowed_load_path` allowlist gate on adversarial path strings
    // (path-traversal attempts, NUL bytes, oversized paths). Returns a typed
    // `McpError` (path denied or path not found) well before any file I/O.
    if let Ok(params) = serde_json::from_slice::<LoadFileParams>(&canonical) {
        let p = rmcp::handler::server::wrapper::Parameters(params);
        let _r = run_async(server.load(p));
    }

    // ── WritesCallerPath: corpus_ingest ──────────────────────────────────
    // CorpusIngestParams requires `dir` and `output` String fields. Denied
    // by default policy (`WritesCallerPath` not in default_allowed); the
    // `enforce_tool_class` typed error fires after deserialization. Exercises
    // the full deserialization + policy-check path.
    if let Ok(params) = serde_json::from_slice::<CorpusIngestParams>(&canonical) {
        let p = rmcp::handler::server::wrapper::Parameters(params);
        let _r = run_async(server.corpus_ingest(p));
    }

    // ── SpawnsSubprocess: apk_yara ───────────────────────────────────────
    // YaraParams has optional fields plus adversarial `rules_src` (inline
    // YARA). Denied by default policy; fires `ToolClassDenied` after
    // deserialization. Exercises `enforce_tool_class` for `SpawnsSubprocess`.
    if let Ok(params) = serde_json::from_slice::<YaraParams>(&canonical) {
        let p = rmcp::handler::server::wrapper::Parameters(params);
        let _r = run_async(server.apk_yara(p));
    }

    // ── ManagesState: triage ─────────────────────────────────────────────
    // TriageParams requires `rowid: i64` and `action: String`. Denied by
    // default policy; fires `ToolClassDenied` after deserialization.
    // Adversarial `rowid` values (i64::MIN, i64::MAX, 0) are all legal JSON
    // numbers and will reach `enforce_tool_class` before the DB path.
    if let Ok(params) = serde_json::from_slice::<TriageParams>(&canonical) {
        let p = rmcp::handler::server::wrapper::Parameters(params);
        let _r = run_async(server.triage(p));
    }

    // ── AuditFullParams: bonus coverage on a rich struct ─────────────────
    // AuditFullParams has entropy (f32), output (Option<String>), mode
    // (Option<String>), and several bool fields with custom defaults.
    // `audit` is in `SpawnsSubprocess` class and is denied by default, but
    // the deserialization of f32 entropy and mode-string parsing run first.
    if let Ok(params) = serde_json::from_slice::<AuditFullParams>(&canonical) {
        // audit() takes a CancellationToken — provide a never-cancelled one.
        let ct = tokio_util::sync::CancellationToken::new();
        let p = rmcp::handler::server::wrapper::Parameters(params);
        let _r = run_async(server.audit(p, ct));
    }
});
