//! End-to-end verification across AI routing, cloud HTTP, Wasmtime,
//! and sandboxed tool execution.

#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use getrusty_ai::cassette::fingerprint_request;
use getrusty_ai::provider::{AiProvider, BoxFuture, caps};
use getrusty_ai::{
    CapabilityRouter, Cassette, CassetteEntry, CassetteProvider, CompletionRequest,
    CompletionResponse, ContentPart, FinishReason, Message, Role, SandboxedToolRegistry, ToolCall,
    ToolDefinition, UsageMetrics, extract_validated_json,
};
use getrusty_ai_cloud::{OpenAiCompatConfig, OpenAiCompatProvider};
use getrusty_core::{
    CapabilityDescriptor, CapabilityId, CapabilitySet, ErrorKind, Result, RustyError, TaintSource,
};
use getrusty_runtime::block_on;
use getrusty_sandbox::{CompiledToolPlugin, SandboxEngine, SandboxPolicy};
use serde::Deserialize;
use serde_json::{Value, json};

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
    let mut request = CompletionRequest::new(vec![Message::text(
        Role::User,
        "Count words and return structured verdict.",
    )]);
    request
        .preferred_capabilities
        .push((CapabilityId::parse(caps::EXECUTION_LOCAL)?, 500));

    let mut cassette = Cassette::new();
    cassette.insert(CassetteEntry {
        request_hash: fingerprint_request(&request)?,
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

    let completion = block_on(router.complete(&request))?;
    assert_eq!(completion.selected_provider, "cloud-replay");
    assert_eq!(completion.attempts.len(), 2);
    assert!(!completion.attempts[0].succeeded);
    assert_eq!(completion.attempts[0].provider_id, "local-gpu-exhausted");
    assert_eq!(
        completion.attempts[0].error_kind,
        Some(ErrorKind::ResourceExhausted)
    );
    assert!(completion.attempts[1].succeeded);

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

fn wordcount_wasm_path() -> PathBuf {
    std::env::var_os("RUSTY_WORDCOUNT_WASM").map_or_else(
        || {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(
                "../../examples/plugins/wordcount-wasm/target/wasm32-wasip2/release/wordcount_wasm.wasm",
            )
        },
        PathBuf::from,
    )
}

fn read_wordcount_wasm() -> Result<Vec<u8>> {
    let path = wordcount_wasm_path();
    std::fs::read(&path).map_err(|error| {
        RustyError::new(
            ErrorKind::Configuration,
            format!(
                "prebuilt wordcount_wasm.wasm not found at '{}': {error}",
                path.display()
            ),
        )
    })
}

fn load_wordcount_plugin(wasm: &[u8]) -> Result<Arc<CompiledToolPlugin>> {
    let engine = SandboxEngine::new()?;
    Ok(Arc::new(engine.load_tool_plugin(
        "wordcount-plugin",
        wasm,
        SandboxPolicy::strict_agent_tool(),
    )?))
}

/// Full end-to-end AI -> untrusted tool call -> Wasmtime component
/// sandbox -> validated tool result pipeline.
///
/// Build the guest component first:
/// `cargo build --manifest-path examples/plugins/wordcount-wasm/Cargo.toml --target wasm32-wasip2 --release`
#[test]
#[ignore = "requires prebuilt examples/plugins/wordcount-wasm component binary"]
fn e2e_agent_executes_wordcount_wasm_component_in_zero_wasi_sandbox() -> Result<()> {
    let wasm = read_wordcount_wasm()?;
    let plugin = load_wordcount_plugin(&wasm)?;
    let mut registry = SandboxedToolRegistry::new();
    registry.register("wordcount", Arc::clone(&plugin))?;

    let request = CompletionRequest::new(vec![Message::text(
        Role::User,
        "How many words are in 'rust without boundaries'?",
    )]);
    let mut cassette = Cassette::new();
    cassette.insert(CassetteEntry {
        request_hash: fingerprint_request(&request)?,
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
    let completion = block_on(router.complete(&request))?;
    let untrusted_call = completion
        .response
        .tool_calls
        .into_iter()
        .next()
        .ok_or_else(|| RustyError::new(ErrorKind::Internal, "expected one tool call"))?;

    let output = registry.execute_untrusted_call(untrusted_call)?;
    assert_eq!(
        output.source(),
        &TaintSource::SandboxedPlugin {
            plugin_id: "wordcount-plugin".to_string(),
        }
    );
    let stats =
        output.validate_with(|value| serde_json::from_str::<WordStats>(&value.payload_json))?;
    assert_eq!(stats.get().words, 3);
    assert_eq!(stats.get().lines, 1);
    assert_eq!(stats.get().bytes, "rust without boundaries".len());
    Ok(())
}

struct LoopbackServer {
    base_url: String,
    requests: Arc<Mutex<Vec<String>>>,
    handle: std::thread::JoinHandle<()>,
}

fn read_http_request(stream: &mut TcpStream) -> Option<String> {
    let mut bytes = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let count = stream.read(&mut chunk).ok()?;
        if count == 0 {
            break;
        }
        bytes.extend_from_slice(chunk.get(..count)?);
        let request = String::from_utf8_lossy(&bytes);
        if let Some(header_end) = request.find("\r\n\r\n") {
            let content_length = request
                .get(..header_end)?
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            if bytes.len() >= header_end + 4 + content_length {
                break;
            }
        }
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn spawn_loopback_server(replies: Vec<String>) -> Result<LoopbackServer> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|error| RustyError::new(ErrorKind::Internal, format!("bind loopback: {error}")))?;
    let port = listener
        .local_addr()
        .map_err(|error| {
            RustyError::new(ErrorKind::Internal, format!("read loopback port: {error}"))
        })?
        .port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&requests);
    let handle = std::thread::spawn(move || {
        for reply in replies {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            if let Some(request) = read_http_request(&mut stream)
                && let Ok(mut requests) = captured.lock()
            {
                requests.push(request);
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                reply.len(),
                reply
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        }
    });
    Ok(LoopbackServer {
        base_url: format!("http://127.0.0.1:{port}/v1"),
        requests,
        handle,
    })
}

fn loopback_replies() -> Vec<String> {
    vec![
        json!({
            "model": "mock-model",
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": "call_wc_1",
                        "type": "function",
                        "function": {
                            "name": "wordcount",
                            "arguments": r#"{"text":"rust without boundaries"}"#,
                        },
                    }],
                },
                "finish_reason": "tool_calls",
            }],
        })
        .to_string(),
        json!({
            "model": "mock-model",
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": r#"{"word_count":3,"approved":true}"#,
                },
                "finish_reason": "stop",
            }],
        })
        .to_string(),
    ]
}

fn loopback_tool_request() -> CompletionRequest {
    CompletionRequest {
        messages: vec![Message::text(
            Role::User,
            "How many words are in 'rust without boundaries'?",
        )],
        tools: vec![ToolDefinition {
            name: "wordcount".to_string(),
            description: "Count words in the supplied text".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {"text": {"type": "string"}},
                "required": ["text"],
                "additionalProperties": false,
            }),
        }],
        structured_output: None,
        max_tokens: None,
        temperature: None,
        preferred_capabilities: Vec::new(),
    }
}

fn followup_request(
    first_request: &CompletionRequest,
    call: ToolCall,
    result: &str,
) -> Result<CompletionRequest> {
    let user_message = first_request
        .messages
        .first()
        .cloned()
        .ok_or_else(|| RustyError::new(ErrorKind::Internal, "missing original user message"))?;
    Ok(CompletionRequest {
        messages: vec![
            user_message,
            Message::assistant_tool_calls(vec![call]),
            Message {
                role: Role::Tool,
                parts: vec![ContentPart::Text {
                    text: result.to_string(),
                }],
                tool_call_id: Some("call_wc_1".to_string()),
                tool_calls: Vec::new(),
            },
        ],
        tools: first_request.tools.clone(),
        structured_output: None,
        max_tokens: None,
        temperature: None,
        preferred_capabilities: Vec::new(),
    })
}

fn assert_followup_request(server: &LoopbackServer) -> Result<()> {
    let requests = server
        .requests
        .lock()
        .map_err(|_| RustyError::new(ErrorKind::Internal, "mock request list is poisoned"))?;
    let second = requests.get(1).ok_or_else(|| {
        RustyError::new(ErrorKind::Internal, "follow-up request was not captured")
    })?;
    let body = second
        .split_once("\r\n\r\n")
        .map(|(_, body)| body)
        .ok_or_else(|| RustyError::new(ErrorKind::Internal, "request had no HTTP body"))?;
    let payload: Value = serde_json::from_str(body)
        .map_err(|error| RustyError::new(ErrorKind::Internal, format!("parse request: {error}")))?;
    assert_eq!(payload["messages"][1]["tool_calls"][0]["id"], "call_wc_1");
    assert_eq!(payload["messages"][2]["tool_call_id"], "call_wc_1");
    Ok(())
}

#[tokio::test]
#[ignore = "requires prebuilt examples/plugins/wordcount-wasm component binary"]
async fn e2e_loopback_tool_history_runs_wasm_then_validates_final_answer() -> Result<()> {
    let wasm = read_wordcount_wasm()?;
    let server = spawn_loopback_server(loopback_replies())?;
    let mut config = OpenAiCompatConfig::local_loopback(
        "loopback-agent",
        server.base_url.clone(),
        "mock-model",
        None,
    );
    config.supports_tools = true;
    let provider = OpenAiCompatProvider::new(config)?;

    let first_request = loopback_tool_request();
    let first = provider.complete(&first_request).await?;
    let untrusted_call = first
        .tool_calls
        .into_iter()
        .next()
        .ok_or_else(|| RustyError::new(ErrorKind::Internal, "expected assistant tool call"))?;
    let call = untrusted_call
        .clone()
        .validate_with(|call| -> core::result::Result<ToolCall, String> {
            if call.call_id == "call_wc_1" && call.name == "wordcount" {
                Ok(call)
            } else {
                Err("unexpected tool call".to_string())
            }
        })?
        .into_inner();

    let plugin = load_wordcount_plugin(&wasm)?;
    let mut registry = SandboxedToolRegistry::new();
    registry.register("wordcount", Arc::clone(&plugin))?;
    let tool_result = registry.execute_untrusted_call(untrusted_call)?;
    let output = tool_result.validate_with(|value| {
        serde_json::from_str::<WordStats>(&value.payload_json)
            .map(|_| value.clone())
            .map_err(|error| error.to_string())
    })?;
    let stats: WordStats = serde_json::from_str(&output.get().payload_json).map_err(|error| {
        RustyError::new(ErrorKind::Internal, format!("parse tool result: {error}"))
    })?;
    assert_eq!(stats.words, 3);

    let followup = followup_request(&first_request, call, &output.get().payload_json)?;
    followup.validate()?;
    let final_response = provider.complete(&followup).await?;
    let verdict = extract_validated_json::<FinalVerdict>(final_response.content)?;
    assert_eq!(
        verdict.get(),
        &FinalVerdict {
            word_count: 3,
            approved: true,
        }
    );

    assert_followup_request(&server)?;
    server
        .handle
        .join()
        .map_err(|_| RustyError::new(ErrorKind::Internal, "mock server thread panicked"))
}
