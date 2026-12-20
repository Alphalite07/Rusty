//! End-to-end verification across `rusty-core`, `rusty-ai`,
//! `rusty-sandbox`, and `rusty-runtime`.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;

use rusty_ai::cassette::fingerprint_request;
use rusty_ai::provider::{AiProvider, BoxFuture, caps};
use rusty_ai::{
    CapabilityRouter, Cassette, CassetteEntry, CassetteProvider, CompletionRequest,
    CompletionResponse, FinishReason, Message, Role, SandboxedToolRegistry, ToolCall, UsageMetrics,
    extract_validated_json,
};
use rusty_core::{
    CapabilityDescriptor, CapabilityId, CapabilitySet, ErrorKind, Result, RustyError, TaintSource,
};
use rusty_runtime::block_on;
use rusty_sandbox::{SandboxEngine, SandboxPolicy};
use serde::Deserialize;

#[derive(Debug, PartialEq, Eq, Deserialize)]
struct FinalVerdict {
    word_count: usize,
    approved: bool,
}

#[derive(Deserialize)]
struct WordStats {
    words: usize,
    lines: usize,
    bytes: usize,
}

/// A local provider that always fails with a fallback-recommended
/// error, simulating an exhausted local GPU.
struct FailingLocalProvider;

impl AiProvider for FailingLocalProvider {
    fn id(&self) -> &'static str {
        "local-gpu-exhausted"
    }

    fn capabilities(&self) -> CapabilitySet {
        let mut set = CapabilitySet::new();
        for cap in [
            caps::TEXT_COMPLETION,
            caps::TOOL_CALLING,
            caps::EXECUTION_LOCAL,
        ] {
            if let Ok(id) = CapabilityId::parse(cap) {
                set.insert(CapabilityDescriptor::available(id));
            }
        }
        set
    }

    fn complete<'a>(
        &'a self,
        _request: &'a CompletionRequest,
    ) -> BoxFuture<'a, Result<CompletionResponse>> {
        Box::pin(async {
            Err(RustyError::new(
                ErrorKind::ResourceExhausted,
                "local VRAM quota exhausted",
            ))
        })
    }
}

#[test]
fn hybrid_router_falls_back_cleanly_and_enforces_taint_validation() -> Result<()> {
    let mut req = CompletionRequest::new(vec![Message::text(
        Role::User,
        "Count words and return structured verdict.",
    )]);
    req.preferred_capabilities
        .push((CapabilityId::parse(caps::EXECUTION_LOCAL)?, 500));

    let mut cassette = Cassette::new();
    cassette.insert(CassetteEntry {
        request_hash: fingerprint_request(&req)?,
        provider_id: "cloud-replay".to_string(),
        model_id: "verified-v1".to_string(),
        content: "```json\n{\"word_count\": 4, \"approved\": true}\n```".to_string(),
        tool_calls: Vec::new(),
        usage: Some(UsageMetrics {
            input_tokens: 18,
            output_tokens: 14,
        }),
        finish_reason: FinishReason::Stop,
    });

    let mut router = CapabilityRouter::new();
    router.register(Arc::new(FailingLocalProvider))?;
    router.register(Arc::new(CassetteProvider::new("cloud-replay", cassette)?))?;

    let completion = block_on(router.complete(&req))?;
    assert_eq!(completion.selected_provider, "cloud-replay");
    assert_eq!(completion.attempts.len(), 2);
    assert!(!completion.attempts[0].succeeded);
    assert_eq!(completion.attempts[0].provider_id, "local-gpu-exhausted");
    assert_eq!(
        completion.attempts[0].error_kind,
        Some(ErrorKind::ResourceExhausted)
    );
    assert!(completion.attempts[1].succeeded);

    // The model text is still Untrusted until validated; promotion
    // happens only through extract_validated_json.
    let validated = extract_validated_json::<FinalVerdict>(completion.response.content)?;
    assert_eq!(
        validated.get(),
        &FinalVerdict {
            word_count: 4,
            approved: true,
        }
    );
    Ok(())
}

/// Full end-to-end AI -> `Untrusted<ToolCall>` -> Wasmtime 48 LTS
/// Component sandbox -> `Untrusted<ToolExecutionOutput>` ->
/// validated result pipeline.
///
/// Build the guest component first:
/// `cargo build --manifest-path examples/plugins/wordcount-wasm/Cargo.toml --target wasm32-wasip2 --release`
/// Then run:
/// `cargo test -p rusty-workspace-suite --test e2e_ai_sandbox -- --ignored`
///
/// The component path defaults to the guest's release target
/// directory and can be overridden with `RUSTY_WORDCOUNT_WASM`
/// (the same variable the sandbox crate's guest test uses).
#[test]
#[ignore = "requires prebuilt examples/plugins/wordcount-wasm component binary"]
fn e2e_agent_executes_wordcount_wasm_component_in_zero_wasi_sandbox() -> Result<()> {
    let wasm_path = std::env::var_os("RUSTY_WORDCOUNT_WASM").map_or_else(
        || {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(
                "../../examples/plugins/wordcount-wasm/target/wasm32-wasip2/release/wordcount_wasm.wasm",
            )
        },
        PathBuf::from,
    );
    let wasm_bytes = std::fs::read(&wasm_path).map_err(|err| {
        RustyError::new(
            ErrorKind::Configuration,
            format!(
                "prebuilt wordcount_wasm.wasm not found at '{}': {err}",
                wasm_path.display()
            ),
        )
    })?;

    let engine = SandboxEngine::new()?;
    let plugin = Arc::new(engine.load_tool_plugin(
        "wordcount-plugin",
        &wasm_bytes,
        SandboxPolicy::strict_agent_tool(),
    )?);

    let mut registry = SandboxedToolRegistry::new();
    registry.register("wordcount", Arc::clone(&plugin))?;

    // Turn 1: the cassette replays a model response carrying an
    // untrusted tool call.
    let turn1_req = CompletionRequest::new(vec![Message::text(
        Role::User,
        "How many words are in 'rust without boundaries'?",
    )]);
    let mut cassette = Cassette::new();
    cassette.insert(CassetteEntry {
        request_hash: fingerprint_request(&turn1_req)?,
        provider_id: "e2e-replay".to_string(),
        model_id: "agent-v1".to_string(),
        content: String::new(),
        tool_calls: vec![ToolCall {
            call_id: "call_wc_1".to_string(),
            name: "wordcount".to_string(),
            arguments_json: r#"{"text":"rust without boundaries"}"#.to_string(),
        }],
        usage: None,
        finish_reason: FinishReason::ToolCalls,
    });

    let mut router = CapabilityRouter::new();
    router.register(Arc::new(CassetteProvider::new("e2e-replay", cassette)?))?;

    let completion = block_on(router.complete(&turn1_req))?;
    assert_eq!(completion.response.tool_calls.len(), 1);

    let untrusted_call = completion
        .response
        .tool_calls
        .into_iter()
        .next()
        .ok_or_else(|| RustyError::new(ErrorKind::Internal, "expected one tool call"))?;

    // Execute strictly inside the zero-WASI Wasmtime 48 LTS sandbox.
    let untrusted_tool_out = registry.execute_untrusted_call(untrusted_call)?;
    assert_eq!(
        untrusted_tool_out.source(),
        &TaintSource::SandboxedPlugin {
            plugin_id: "wordcount-plugin".to_string()
        }
    );

    let validated_stats = untrusted_tool_out
        .validate_with(|out| serde_json::from_str::<WordStats>(&out.payload_json))?;
    assert_eq!(validated_stats.get().words, 3);
    assert_eq!(validated_stats.get().lines, 1);
    assert_eq!(validated_stats.get().bytes, "rust without boundaries".len());
    Ok(())
}
