//! End-to-end test for the `examples/plugins/wordcount-wasm` guest.
//!
//! The guest is a standalone workspace targeting `wasm32-wasip2`, so
//! its built component is not available to a plain `cargo test`.
//! Build it first, then point this test at the artifact:
//!
//! ```sh
//! cargo build --manifest-path examples/plugins/wordcount-wasm/Cargo.toml \
//!     --target wasm32-wasip2 --release
//! RUSTY_WORDCOUNT_WASM=examples/plugins/wordcount-wasm/target/wasm32-wasip2/release/wordcount_wasm.wasm \
//!     cargo test -p getrusty-sandbox --test wordcount_guest -- --ignored
//! ```
//!
//! The test is `#[ignore]`d so the default suite stays hermetic; CI
//! runs it explicitly after building the guest. It loads the
//! component under the default zero-WASI policy — the guest is
//! `no_std` precisely so this works without the `wasi-p2` feature.

#![forbid(unsafe_code)]

use getrusty_core::{ErrorKind, Result, RustyError};
use getrusty_sandbox::{SandboxEngine, SandboxPolicy};

#[test]
#[ignore = "requires the built wordcount guest; see file docs"]
fn wordcount_guest_runs_under_zero_wasi_policy() -> Result<()> {
    let path = std::env::var("RUSTY_WORDCOUNT_WASM").map_err(|_| {
        RustyError::new(
            ErrorKind::Configuration,
            "RUSTY_WORDCOUNT_WASM must point at the built wordcount_wasm.wasm",
        )
    })?;
    let wasm = std::fs::read(&path).map_err(|err| {
        RustyError::new(
            ErrorKind::InvalidInput,
            format!("cannot read guest component at {path}: {err}"),
        )
    })?;

    let engine = SandboxEngine::new()?;
    let plugin = engine.load_tool_plugin("wordcount", &wasm, SandboxPolicy::default())?;

    let metadata = plugin
        .describe()?
        .validate_with(|meta| -> core::result::Result<_, String> {
            if meta.name == "wordcount" {
                Ok(meta)
            } else {
                Err(format!("unexpected tool name '{}'", meta.name))
            }
        })?;
    assert_eq!(metadata.get().version, "0.1.0");

    let report = plugin.invoke(
        "e2e-1",
        r#"{"text":"hello brave new world\nsecond line here"}"#,
    )?;
    let payload = report
        .output
        .validate_with(|p| -> core::result::Result<_, String> {
            if p.media_type == "application/json" {
                Ok(p.payload_json)
            } else {
                Err(format!("unexpected media type '{}'", p.media_type))
            }
        })?;
    assert_eq!(payload.get(), r#"{"words":7,"lines":2,"bytes":38}"#);
    assert!(report.fuel_consumed > 0);
    // The guest logs only the correlation id, never payload text.
    assert_eq!(report.logs.len(), 1);
    assert!(report.logs[0].message.contains("e2e-1"));
    assert!(!report.logs[0].message.contains("hello"));

    // Invalid input is a guest-reported InvalidInput, not a trap.
    let err = plugin
        .invoke("e2e-2", r#"{"text":"x","extra":true}"#)
        .err()
        .ok_or_else(|| RustyError::new(ErrorKind::Internal, "unknown field must be rejected"))?;
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    Ok(())
}
