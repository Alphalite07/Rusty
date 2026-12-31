//! Getting-started example: capability-negotiated AI routing with
//! taint-enforced structured output, replayed offline from a
//! cassette (no API key, no network).
//!
//! Run with:
//! `cargo run -p getrusty --features ai,runtime --example getting_started`
//!
//! This file is the compiled source of the snippet in
//! `docs/getting-started.md`; keep the two in sync.

#![forbid(unsafe_code)]

use std::sync::Arc;

use getrusty::ai::cassette::fingerprint_request;
use getrusty::ai::{
    CapabilityRouter, Cassette, CassetteEntry, CassetteProvider, CompletionRequest, FinishReason,
    Message, Role, extract_validated_json,
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct Verdict {
    safe: bool,
}

fn main() -> getrusty::core::Result<()> {
    let request = CompletionRequest::new(vec![Message::text(Role::User, "Classify input")]);

    // Record a deterministic offline response for exactly this
    // request, as a CI cassette would contain.
    let mut cassette = Cassette::new();
    cassette.insert(CassetteEntry {
        request_hash: fingerprint_request(&request)?,
        provider_id: "demo".to_string(),
        model_id: "offline-v1".to_string(),
        content: r#"{"safe": true}"#.to_string(),
        tool_calls: Vec::new(),
        usage: None,
        finish_reason: FinishReason::Stop,
    });

    let mut router = CapabilityRouter::new();
    router.register(Arc::new(CassetteProvider::new("ci-replay", cassette)?))?;

    // The router is executor-agnostic; drive it with the
    // zero-dependency bridge from getrusty-runtime.
    let outcome = getrusty::runtime::block_on(router.complete(&request))?;
    assert_eq!(outcome.selected_provider, "ci-replay");

    // Model text stays Untrusted until validated into a domain type.
    let validated = extract_validated_json::<Verdict>(outcome.response.content)?;
    assert!(validated.get().safe);
    println!("getting_started: verdict safe={}", validated.get().safe);
    Ok(())
}
