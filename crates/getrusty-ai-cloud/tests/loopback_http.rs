//! Loopback HTTP integration tests for `OpenAiCompatProvider`.
//!
//! A tiny `std` mock server binds `127.0.0.1:0` and replays canned
//! responses, so the real `reqwest` client, request encoding, bearer
//! header injection, status classification, router fallback, and
//! `Untrusted` response wrapping are exercised end to end with no
//! network and no API key.
//!
//! `AnthropicProvider` is HTTPS-only by design (plaintext loopback is
//! deliberately not permitted for it), so it cannot be pointed at a
//! plaintext mock without weakening the endpoint guard; its request
//! and response codecs are covered by the unit tests in
//! `src/anthropic.rs`.

#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use getrusty_ai::cassette::fingerprint_request;
use getrusty_ai::{
    AiProvider, CapabilityRouter, Cassette, CassetteEntry, CassetteProvider, CompletionRequest,
    FinishReason, Message, Role,
};
use getrusty_ai_cloud::{
    AnthropicConfig, AnthropicProvider, OpenAiCompatConfig, OpenAiCompatProvider,
};
use getrusty_core::{ErrorKind, Result, Retryability, RustyError, SecretString};

/// Canned HTTP reply: status line text and JSON body.
struct Canned {
    status: &'static str,
    content_type: &'static str,
    body: String,
}

/// Running mock server plus the raw requests it has captured.
struct MockServer {
    base_url: String,
    requests: Arc<Mutex<Vec<String>>>,
    handle: JoinHandle<()>,
}

fn internal(message: impl Into<String>) -> RustyError {
    RustyError::new(ErrorKind::Internal, message)
}

fn read_request(stream: &mut TcpStream) -> Option<String> {
    let mut data = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let read = stream.read(&mut chunk).ok()?;
        if read == 0 {
            break;
        }
        data.extend_from_slice(chunk.get(..read)?);
        let text = String::from_utf8_lossy(&data).into_owned();
        if let Some(split) = text.find("\r\n\r\n") {
            let headers = text.get(..split)?;
            let length = headers
                .lines()
                .find_map(|line| {
                    let lower = line.to_ascii_lowercase();
                    lower
                        .strip_prefix("content-length:")
                        .and_then(|value| value.trim().parse::<usize>().ok())
                })
                .unwrap_or(0);
            if data.len() >= split + 4 + length {
                break;
            }
        }
    }
    Some(String::from_utf8_lossy(&data).into_owned())
}

/// Serves exactly `replies.len()` connections, one canned reply each.
fn spawn_server(replies: Vec<Canned>) -> Result<MockServer> {
    let listener =
        TcpListener::bind("127.0.0.1:0").map_err(|err| internal(format!("bind: {err}")))?;
    let port = listener
        .local_addr()
        .map_err(|err| internal(format!("addr: {err}")))?
        .port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&requests);
    let handle = std::thread::spawn(move || {
        for reply in replies {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            if let Some(request) = read_request(&mut stream)
                && let Ok(mut guard) = captured.lock()
            {
                guard.push(request);
            }
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                reply.status,
                reply.content_type,
                reply.body.len(),
                reply.body
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        }
    });
    Ok(MockServer {
        base_url: format!("http://127.0.0.1:{port}/v1"),
        requests,
        handle,
    })
}

fn ok_body(content: &str) -> String {
    format!(
        r#"{{"choices":[{{"message":{{"role":"assistant","content":"{content}"}},"finish_reason":"stop"}}],"usage":{{"prompt_tokens":3,"completion_tokens":2}}}}"#
    )
}

fn request() -> CompletionRequest {
    CompletionRequest::new(vec![Message::text(Role::User, "Classify input")])
}

fn provider(server: &MockServer, key: &str) -> Result<OpenAiCompatProvider> {
    OpenAiCompatProvider::new(OpenAiCompatConfig::local_loopback(
        "mock-openai",
        server.base_url.clone(),
        "mock-model",
        Some(SecretString::new(key)),
    ))
}

#[tokio::test]
async fn encodes_request_injects_bearer_secret_and_taints_response() -> Result<()> {
    let server = spawn_server(vec![Canned {
        status: "200 OK",
        content_type: "application/json",
        body: ok_body("hello from mock"),
    }])?;
    let provider = provider(&server, "sk-loopback-secret")?;

    let response = provider.complete(&request()).await?;
    server
        .handle
        .join()
        .map_err(|_| internal("mock server thread panicked"))?;

    let captured = server
        .requests
        .lock()
        .map_err(|_| internal("poisoned"))?
        .clone();
    let raw = captured
        .first()
        .ok_or_else(|| internal("no request captured"))?;
    assert!(raw.starts_with("POST /v1/chat/completions "), "{raw}");
    assert!(
        raw.to_ascii_lowercase()
            .contains("authorization: bearer sk-loopback-secret"),
        "bearer header missing"
    );
    assert!(raw.contains(r#""model":"mock-model""#), "{raw}");
    assert!(raw.contains("Classify input"), "{raw}");

    assert_eq!(response.provider_id, "mock-openai");
    assert_eq!(response.finish_reason, FinishReason::Stop);
    // The model text is only reachable through explicit validation.
    let debug = format!("{:?}", response.content);
    assert!(
        !debug.contains("hello from mock"),
        "payload leaked: {debug}"
    );
    let validated = response.content.validate_with(Ok::<String, String>)?;
    assert_eq!(validated.get(), "hello from mock");
    // The API key must never appear in the provider's Debug output.
    assert!(!format!("{provider:?}").contains("sk-loopback-secret"));
    Ok(())
}

#[tokio::test]
async fn http_429_is_classified_as_fallback_recommended() -> Result<()> {
    let server = spawn_server(vec![Canned {
        status: "429 Too Many Requests",
        content_type: "application/json",
        body: r#"{"error":{"message":"rate limited"}}"#.to_string(),
    }])?;
    let provider = provider(&server, "sk-loopback-secret")?;

    let err = provider
        .complete(&request())
        .await
        .err()
        .ok_or_else(|| internal("429 must be an error"))?;
    server
        .handle
        .join()
        .map_err(|_| internal("mock server thread panicked"))?;
    assert_eq!(err.retryability(), Retryability::FallbackRecommended);
    assert!(!err.message().contains("sk-loopback-secret"));
    Ok(())
}

#[tokio::test]
async fn router_falls_back_from_http_429_to_cassette() -> Result<()> {
    let server = spawn_server(vec![Canned {
        status: "429 Too Many Requests",
        content_type: "application/json",
        body: r#"{"error":{"message":"rate limited"}}"#.to_string(),
    }])?;
    let request = request();

    let mut cassette = Cassette::new();
    cassette.insert(CassetteEntry {
        request_hash: fingerprint_request(&request)?,
        provider_id: "replay".to_string(),
        model_id: "offline".to_string(),
        content: "fallback answer".to_string(),
        tool_calls: Vec::new(),
        usage: None,
        finish_reason: FinishReason::Stop,
    });

    let mut router = CapabilityRouter::new();
    router.register(Arc::new(provider(&server, "sk-loopback-secret")?))?;
    router.register(Arc::new(CassetteProvider::new("replay", cassette)?))?;

    let result = router.complete(&request).await?;
    server
        .handle
        .join()
        .map_err(|_| internal("mock server thread panicked"))?;

    assert_eq!(result.selected_provider, "replay");
    let first = result
        .attempts
        .first()
        .ok_or_else(|| internal("no attempts"))?;
    assert_eq!(first.provider_id, "mock-openai");
    assert!(!first.succeeded);
    assert!(result.attempts.iter().any(|attempt| attempt.succeeded));
    Ok(())
}

#[tokio::test]
async fn streams_tainted_deltas_usage_and_finish_reason() -> Result<()> {
    let server = spawn_server(vec![Canned {
        status: "200 OK",
        content_type: "text/event-stream",
        body: concat!(
            "data: {\"choices\":[{\"delta\":{\"content\":\"hello \"},\"finish_reason\":null}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"world\"},\"finish_reason\":null}]}\n\n",
            "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2}}\n\n",
            "data: [DONE]\n\n",
        )
        .to_string(),
    }])?;
    let provider = provider(&server, "sk-loopback-secret")?;
    let controller = getrusty_core::ShutdownController::new();
    let mut stream = provider.stream(&request(), controller.token()).await?;

    let first = stream
        .next()
        .await?
        .ok_or_else(|| internal("missing first text delta"))?;
    let first_text = first
        .delta
        .ok_or_else(|| internal("first update had no text"))?
        .validate_with(Ok::<String, String>)?;
    assert_eq!(first_text.get(), "hello ");

    let second = stream
        .next()
        .await?
        .ok_or_else(|| internal("missing second text delta"))?;
    let second_text = second
        .delta
        .ok_or_else(|| internal("second update had no text"))?
        .validate_with(Ok::<String, String>)?;
    assert_eq!(second_text.get(), "world");

    let finish = stream
        .next()
        .await?
        .ok_or_else(|| internal("missing terminal update"))?;
    assert_eq!(finish.finish_reason, Some(FinishReason::Stop));
    assert_eq!(
        finish.usage,
        Some(getrusty_ai::UsageMetrics {
            input_tokens: 3,
            output_tokens: 2,
        })
    );
    assert!(stream.next().await?.is_none());
    server
        .handle
        .join()
        .map_err(|_| internal("mock server thread panicked"))?;
    Ok(())
}

#[tokio::test]
async fn streaming_rejects_truncated_bad_json_and_oversized_sse_frames() -> Result<()> {
    let cases = [
        ("truncated", "data: {\"choices\":[]}".to_string()),
        ("bad-json", "data: {broken}\n\n".to_string()),
        (
            "oversized",
            format!("data: {}\n\n", "x".repeat(http_guard_frame_cap())),
        ),
    ];
    for (case, body) in cases {
        let server = spawn_server(vec![Canned {
            status: "200 OK",
            content_type: "text/event-stream",
            body,
        }])?;
        let provider = provider(&server, "sk-loopback-secret")?;
        let controller = getrusty_core::ShutdownController::new();
        let mut stream = provider.stream(&request(), controller.token()).await?;
        let error = stream
            .next()
            .await
            .err()
            .ok_or_else(|| internal("invalid SSE stream should fail"))?;
        assert_eq!(error.kind(), ErrorKind::UpstreamFailure, "{case}");
        server
            .handle
            .join()
            .map_err(|_| internal("mock server thread panicked"))?;
    }
    Ok(())
}

#[tokio::test]
async fn streaming_observes_shutdown_cancellation() -> Result<()> {
    let server = spawn_server(vec![Canned {
        status: "200 OK",
        content_type: "text/event-stream",
        body: "data: {\"choices\":[]}".to_string(),
    }])?;
    let provider = provider(&server, "sk-loopback-secret")?;
    let controller = getrusty_core::ShutdownController::new();
    let mut stream = provider.stream(&request(), controller.token()).await?;
    controller.trigger();

    let error = stream
        .next()
        .await
        .err()
        .ok_or_else(|| internal("cancelled stream should fail"))?;
    assert_eq!(error.kind(), ErrorKind::Cancelled);
    server
        .handle
        .join()
        .map_err(|_| internal("mock server thread panicked"))?;
    Ok(())
}

const fn http_guard_frame_cap() -> usize {
    64 * 1024
}

/// Opt-in live OpenAI-compatible smoke test.
///
/// Set `RUSTY_LIVE_OPENAI_BASE_URL`, `RUSTY_LIVE_OPENAI_MODEL`, and
/// `RUSTY_LIVE_OPENAI_API_KEY`, then run with `--ignored`.
#[tokio::test]
#[ignore = "requires live OpenAI-compatible credentials"]
async fn live_openai_compat_when_configured() -> Result<()> {
    let Ok(base_url) = std::env::var("RUSTY_LIVE_OPENAI_BASE_URL") else {
        return Ok(());
    };
    let Ok(model) = std::env::var("RUSTY_LIVE_OPENAI_MODEL") else {
        return Ok(());
    };
    let Ok(api_key) = std::env::var("RUSTY_LIVE_OPENAI_API_KEY") else {
        return Ok(());
    };

    let provider = OpenAiCompatProvider::new(OpenAiCompatConfig::cloud(
        "live-openai",
        base_url,
        model,
        SecretString::new(api_key),
    ))?;
    let response = provider.complete(&request()).await?;
    assert_eq!(response.provider_id, "live-openai");
    Ok(())
}

/// Opt-in live Anthropic Messages smoke test.
///
/// Set `RUSTY_LIVE_ANTHROPIC_MODEL` and `RUSTY_LIVE_ANTHROPIC_API_KEY`,
/// then run with `--ignored`.
#[tokio::test]
#[ignore = "requires live Anthropic credentials"]
async fn live_anthropic_when_configured() -> Result<()> {
    let Ok(model) = std::env::var("RUSTY_LIVE_ANTHROPIC_MODEL") else {
        return Ok(());
    };
    let Ok(api_key) = std::env::var("RUSTY_LIVE_ANTHROPIC_API_KEY") else {
        return Ok(());
    };

    let provider = AnthropicProvider::new(AnthropicConfig::new(model, SecretString::new(api_key)))?;
    let response = provider.complete(&request()).await?;
    assert_eq!(response.provider_id, "anthropic");
    Ok(())
}
