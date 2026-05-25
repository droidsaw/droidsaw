//! Integration tests for the MCP concurrency semaphore + rate limiter.
//!
//! Acceptance gates from the `mcp-concurrency-cap` brief:
//! - G1: 3 concurrent audit-full calls when max=1 — second and third receive
//!   `ConcurrencyExceeded`; first still holds the permit.
//! - G2: 10 sequential audit-full calls in the same rate window when limit=2 —
//!   first 2 pass, 3rd is rate-limited.
//! - G3: ReadOnly tools are always admitted (never concurrency-capped).
//! - G4: refused_total counter increments on each refusal.
//! - G5: subprocess timeout env var is read correctly.
//!
//! These tests exercise the concurrency/rate-limit logic directly
//! (no MCP wire; no real APK required).

#![cfg(feature = "mcp")]

use droidsaw::mcp::concurrency::{ConcurrencyConfig, ToolClass};

fn cfg(max_concurrent: usize, max_per_min: u32) -> ConcurrencyConfig {
    ConcurrencyConfig::new(max_concurrent, max_concurrent, max_concurrent, max_concurrent, max_per_min)
}

// G1 — concurrency cap: second concurrent call is refused.
#[tokio::test]
async fn test_concurrency_cap_max1() {
    let c = cfg(1, 100); // max 1 concurrent, generous rate limit

    // First acquire succeeds and holds the permit.
    let p1 = c.acquire(ToolClass::AuditFull);
    assert!(p1.is_ok(), "first acquire should succeed");

    // Second acquire is refused (max=1 concurrent, permit still held).
    let p2 = c.acquire(ToolClass::AuditFull);
    assert!(
        p2.is_err(),
        "second acquire should fail with ConcurrencyExceeded (max=1 concurrent)"
    );

    // Third acquire is also refused.
    let p3 = c.acquire(ToolClass::AuditFull);
    assert!(p3.is_err(), "third acquire should also fail");

    // After dropping the first permit, a new acquire should succeed.
    drop(p1);
    let p4 = c.acquire(ToolClass::AuditFull);
    assert!(p4.is_ok(), "acquire after permit drop should succeed");
}

// G2 — rate limit: third call within the window is refused.
#[tokio::test]
async fn test_rate_limit_max2_per_min() {
    // max 100 concurrent (not the bottleneck), max 2 calls per minute.
    let c = cfg(100, 2);

    let p1 = c.acquire(ToolClass::AuditFull);
    assert!(p1.is_ok(), "first call should pass");

    let p2 = c.acquire(ToolClass::AuditFull);
    assert!(p2.is_ok(), "second call should pass");

    // Third call in the same 60-second window is rate-limited.
    let p3 = c.acquire(ToolClass::AuditFull);
    assert!(
        p3.is_err(),
        "third call in same window should be rate-limited"
    );

    // Verify the error type is distinguishable (RateLimit vs Concurrency).
    // The MCP error data field carries "type": "RateLimitExceeded".
    let err = p3.unwrap_err();
    let data = err.data.expect("error should carry structured data");
    assert_eq!(
        data["type"].as_str(),
        Some("RateLimitExceeded"),
        "error type should be RateLimitExceeded, not ConcurrencyExceeded"
    );
}

// G3 — ReadOnly tools bypass both gates.
#[tokio::test]
async fn test_readonly_always_admitted() {
    // max=0 would block ALL non-ReadOnly tools.
    // ReadOnly must still pass.
    let c = cfg(0, 0);

    let result = c.acquire(ToolClass::ReadOnly);
    assert!(result.is_ok(), "ReadOnly should always be admitted");
    assert!(
        result.unwrap().is_none(),
        "ReadOnly returns None permit (no slot held)"
    );
}

// G4 — refused_total counter tracks all refusals across classes.
#[tokio::test]
async fn test_refused_total_counter() {
    let c = cfg(1, 100);

    // Consume the single permit.
    let _p = c.acquire(ToolClass::AuditFull);

    // Two more attempts are refused.
    let _ = c.acquire(ToolClass::AuditFull);
    let _ = c.acquire(ToolClass::AuditFull);

    assert_eq!(
        c.refused_total(),
        2,
        "refused_total should count both concurrency refusals"
    );

    // Rate-limit refusals also increment the counter.
    let c2 = cfg(100, 1);
    let _ = c2.acquire(ToolClass::AuditFull); // consumes the 1 token
    let _ = c2.acquire(ToolClass::AuditFull); // rate-limited
    assert_eq!(
        c2.refused_total(),
        1,
        "rate-limit refusal increments refused_total"
    );
}

// G5 — subprocess timeout env var.
#[test]
fn test_subprocess_timeout_env_var() {
    use droidsaw::mcp::subprocess::subprocess_timeout_secs;

    // Default (env not set).
    // SAFETY: single-threaded test; no other thread reads this var concurrently.
    unsafe { std::env::remove_var("DROIDSAW_MCP_SUBPROCESS_TIMEOUT_SEC") };
    assert_eq!(subprocess_timeout_secs(), 600, "default timeout should be 600s");

    // Override via env var.
    // SAFETY: single-threaded test; no other thread reads this var concurrently.
    unsafe { std::env::set_var("DROIDSAW_MCP_SUBPROCESS_TIMEOUT_SEC", "120") };
    assert_eq!(subprocess_timeout_secs(), 120, "env var should override default");

    // Invalid value falls back to default.
    // SAFETY: single-threaded test; no other thread reads this var concurrently.
    unsafe { std::env::set_var("DROIDSAW_MCP_SUBPROCESS_TIMEOUT_SEC", "not-a-number") };
    assert_eq!(subprocess_timeout_secs(), 600, "invalid env var should fall back to default");

    // Clean up.
    // SAFETY: single-threaded test; no other thread reads this var concurrently.
    unsafe { std::env::remove_var("DROIDSAW_MCP_SUBPROCESS_TIMEOUT_SEC") };
}

// G6 — ConcurrencyExceeded error data carries discriminable class + max.
#[tokio::test]
async fn test_concurrency_error_data_shape() {
    let c = cfg(1, 100);
    let _p = c.acquire(ToolClass::AuditFull); // holds the permit

    let err = c.acquire(ToolClass::AuditFull).unwrap_err();
    let data = err.data.expect("ConcurrencyExceeded should carry data");

    assert_eq!(data["type"].as_str(), Some("ConcurrencyExceeded"));
    assert_eq!(data["class"].as_str(), Some("audit-full"));
    assert_eq!(data["max_concurrent"].as_u64(), Some(1));
}

// G7 — multiple tool classes are independent (audit-full cap doesn't affect decompile-all).
#[tokio::test]
async fn test_classes_are_independent() {
    let c = cfg(1, 100);

    // Hold the audit-full permit.
    let _p_audit = c.acquire(ToolClass::AuditFull);

    // audit-full is exhausted.
    assert!(c.acquire(ToolClass::AuditFull).is_err());

    // But decompile-all still has capacity.
    assert!(
        c.acquire(ToolClass::DecompileAll).is_ok(),
        "decompile-all cap is independent of audit-full cap"
    );
}

// G8 — decompile handler is gated through ToolClass::Default.
//
// Concurrency::new(max_concurrent_default=N) sets the Default-class semaphore
// to N permits. Acquiring N times exhausts the pool; the (N+1)th call returns
// ConcurrencyExceeded with class="default". This mirrors the decompile handler's
// `self.concurrency.acquire(ToolClass::Default)?` gate.
#[tokio::test]
async fn test_decompile_default_class_gated() {
    // N = 2 (Default-class default cap).
    let max = 2usize;
    // Build config with audit/decompile-all/taint at 100 (not the bottleneck);
    // Default class capped at `max` concurrent.
    let c = ConcurrencyConfig::new(
        /* audit_full */ 100,
        /* decompile_all */ 100,
        /* taint_analyze */ 100,
        /* default */ max,
        /* max_per_min */ 100,
    );

    // Exhaust all Default-class permits.
    let permits: Vec<_> = (0..max)
        .map(|_| c.acquire(ToolClass::Default).expect("should succeed while under cap"))
        .collect();

    // One more Default-class call must be refused.
    let over_cap = c.acquire(ToolClass::Default);
    assert!(
        over_cap.is_err(),
        "decompile gate: (N+1)th Default-class call should return ConcurrencyExceeded"
    );

    // Verify error carries the correct discriminating shape.
    let err = over_cap.unwrap_err();
    let data = err.data.expect("ConcurrencyExceeded should carry structured data");
    assert_eq!(
        data["type"].as_str(),
        Some("ConcurrencyExceeded"),
        "error type should be ConcurrencyExceeded, not RateLimitExceeded"
    );
    assert_eq!(
        data["class"].as_str(),
        Some("default"),
        "error class should be 'default' matching ToolClass::Default"
    );
    assert_eq!(
        data["max_concurrent"].as_u64(),
        Some(max as u64),
        "error max_concurrent should reflect the configured cap"
    );

    // Releasing one permit opens the gate again.
    drop(permits);
    assert!(
        c.acquire(ToolClass::Default).is_ok(),
        "Default-class acquire should succeed after permit release"
    );
}
