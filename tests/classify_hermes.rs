//! End-to-end test for the `classify()` → `classify_hermes()` downcast
//! arm added by `droidsaw-audit-hermes-typed-errors`. Locks the contract
//! that:
//!
//! 1. `HbcOwned::parse` (which calls `HbcFile::parse` and wraps via
//!    `anyhow::Error::new`) preserves the concrete `HermesError` type in
//!    the error chain — `anyhow::anyhow!(e)` on a `String` would NOT
//!    (which is why the stream replaced the wrapper call site).
//! 2. `classify()` downcasts `HermesError` into `ErrorClass::UserInput`
//!    without needing the `"no hermes" / "no bytecode"` substring
//!    heuristic fallback at `src/error.rs`.

use droidsaw::context::HbcOwned;
use droidsaw::error::{ErrorClass, classify};
use droidsaw_hermes::error::HermesError;

#[test]
fn bad_magic_classifies_as_user_input_via_typed_downcast() {
    // 128-byte buffer (passes HeaderTooSmall gate) with bad magic.
    let mut buf = vec![0u8; 128];
    buf[..8].copy_from_slice(b"NOTHERMS");

    let err = match HbcOwned::parse(buf, None) {
        Ok(_) => panic!("parser must reject NOTHERMS magic"),
        Err(e) => e,
    };

    // The typed variant must be recoverable from the anyhow error chain
    // — this is what the new `classify_hermes` downcast depends on.
    let typed = err
        .chain()
        .find_map(|c| c.downcast_ref::<HermesError>())
        .expect("HermesError must be reachable in the error chain");
    assert!(
        matches!(typed, HermesError::InvalidMagic { .. }),
        "expected InvalidMagic; got {typed:?}"
    );

    // End-to-end: classify() returns UserInput without falling through to
    // the substring heuristics.
    assert_eq!(classify(&err), ErrorClass::UserInput);
}

#[test]
fn empty_buffer_classifies_as_user_input_via_typed_downcast() {
    let err = match HbcOwned::parse(Vec::new(), None) {
        Ok(_) => panic!("parser must reject empty buffer"),
        Err(e) => e,
    };
    let typed = err
        .chain()
        .find_map(|c| c.downcast_ref::<HermesError>())
        .expect("HermesError must be reachable in the error chain");
    assert!(
        matches!(typed, HermesError::HeaderTooSmall { got: 0 }),
        "expected HeaderTooSmall; got {typed:?}"
    );
    assert_eq!(classify(&err), ErrorClass::UserInput);
}
