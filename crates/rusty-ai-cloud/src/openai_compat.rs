//! OpenAI-compatible chat-completions provider.
//!
//! Speaks `POST {base_url}/chat/completions` with bearer auth,
//! which covers `OpenAI` itself, most hosted gateways, and local
//! servers (Ollama, llama.cpp, LM Studio, vLLM) that implement the
//! same wire format. Use [`OpenAiCompatConfig::cloud`] for remote
//! endpoints (HTTPS, API key required) and
//! [`OpenAiCompatConfig::local_loopback`] for a local server
//! (plaintext allowed only to exact loopback, key optional).
//!
//! Known limitation, inherited from `rusty-ai`'s message model: an
//! assistant message cannot carry the tool calls it originally
//! emitted, so multi-turn tool history is replayed as assistant
//! text plus `role: "tool"` results. Strict servers that require
//! the assistant `tool_calls` echo may reject such histories; the
//! failure surfaces as a classified non-retryable error, never a
//! silent drop.

use std::time::Duration;

use rusty_ai::types::MAX_ID_BYTES;
use rusty_ai::{
    AiProvider, BoxFuture, CompletionRequest, CompletionResponse, ContentPart, FinishReason,
    MediaSource, Message, Role, ToolCall, UsageMetrics,
};
use rusty_core::{
    CapabilitySet, ErrorKind, Result, Retryability, RustyError, SecretString, untrusted_ai_output,
};
use serde_json::{Value, json};

use crate::http_guard::{
    self, DEFAULT_TIMEOUT, EndpointLocality, MAX_TOOL_CALLS, ValidatedEndpoint,
};

/// Configuration for [`OpenAiCompatProvider`].
///
/// Fields are public for adjustment after construction; every
/// field is validated by [`OpenAiCompatProvider::new`], so an
/// invalid combination can never produce a live provider. The
/// `Debug` implementation is safe to log: the API key is a
/// [`SecretString`] and prints redacted.
#[derive(Debug, Clone)]
// Four independent operator toggles; a state machine would obscure the config surface.
#[allow(clippy::struct_excessive_bools)]
pub struct OpenAiCompatConfig {
    /// Stable provider id reported to the router (for example
    /// `"openai"` or `"ollama-local"`).
    pub provider_id: String,
    /// Base URL, for example `https://api.openai.com/v1`. Must
    /// pass [`http_guard::validate_endpoint_url`]: HTTPS, or exact
    /// loopback HTTP when `allow_insecure_loopback` is set. No
    /// userinfo, query string, or fragment.
    pub base_url: String,
    /// Model identifier sent with every request.
    pub model: String,
    /// Bearer API key. Required for cloud endpoints; may be `None`
    /// only for loopback endpoints (typical local servers).
    pub api_key: Option<SecretString>,
    /// Explicitly allow plaintext `http://` to an exact loopback
    /// host. Has no effect on remote hosts, which always require
    /// HTTPS.
    pub allow_insecure_loopback: bool,
    /// Whole-request timeout, within
    /// [`http_guard::MIN_TIMEOUT`]..=[`http_guard::MAX_TIMEOUT`].
    pub timeout: Duration,
    /// Advertise and accept image input. Set this only if the
    /// configured model actually accepts images; requests with
    /// images are rejected locally when it is `false`.
    pub supports_vision: bool,
    /// Advertise and accept `response_format` JSON-schema mode.
    pub supports_json_schema: bool,
    /// Advertise and accept tool calling.
    pub supports_tools: bool,
}

impl OpenAiCompatConfig {
    /// Config for a remote HTTPS endpoint. Vision, JSON-schema,
    /// and tool calling default to supported (true for current
    /// hosted models); turn flags off for models that lack them so
    /// routing stays honest.
    #[must_use]
    pub fn cloud(
        provider_id: impl Into<String>,
        base_url: impl Into<String>,
        model: impl Into<String>,
        api_key: SecretString,
    ) -> Self {
        Self {
            provider_id: provider_id.into(),
            base_url: base_url.into(),
            model: model.into(),
            api_key: Some(api_key),
            allow_insecure_loopback: false,
            timeout: DEFAULT_TIMEOUT,
            supports_vision: true,
            supports_json_schema: true,
            supports_tools: true,
        }
    }

    /// Config for a local OpenAI-compatible server on loopback,
    /// for example `http://127.0.0.1:11434/v1`. Plaintext is
    /// permitted to exact loopback only, and the API key may be
    /// omitted. Capability flags default to unsupported because
    /// local models vary widely; enable what your model actually
    /// does.
    #[must_use]
    pub fn local_loopback(
        provider_id: impl Into<String>,
        base_url: impl Into<String>,
        model: impl Into<String>,
        api_key: Option<SecretString>,
    ) -> Self {
        Self {
            provider_id: provider_id.into(),
            base_url: base_url.into(),
            model: model.into(),
            api_key,
            allow_insecure_loopback: true,
            timeout: DEFAULT_TIMEOUT,
            supports_vision: false,
            supports_json_schema: false,
            supports_tools: false,
        }
    }
}

/// An [`AiProvider`] backed by an OpenAI-compatible HTTP endpoint.
///
/// Construction validates the whole config and builds the guarded
/// HTTP client (redirects and proxies disabled, bounded timeout);
/// a constructed provider is always safe to call.
pub struct OpenAiCompatProvider {
    config: OpenAiCompatConfig,
    endpoint: ValidatedEndpoint,
    client: reqwest::Client,
}

impl std::fmt::Debug for OpenAiCompatProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Config Debug is redacted via SecretString; the client is
        // deliberately not shown.
        f.debug_struct("OpenAiCompatProvider")
            .field("config", &self.config)
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

impl OpenAiCompatProvider {
    /// Validates `config` and builds the provider.
    ///
    /// # Errors
    /// Returns [`ErrorKind::Configuration`] if the provider id or
    /// model is empty/overlong/contains whitespace or control
    /// characters, the base URL fails
    /// [`http_guard::validate_endpoint_url`], a cloud endpoint has
    /// no API key, the API key is empty or contains whitespace
    /// (header-injection defence), or the timeout is out of
    /// bounds.
    pub fn new(config: OpenAiCompatConfig) -> Result<Self> {
        http_guard::validate_label("provider_id", &config.provider_id, MAX_ID_BYTES)?;
        http_guard::validate_label("model", &config.model, 256)?;
        let endpoint =
            http_guard::validate_endpoint_url(&config.base_url, config.allow_insecure_loopback)?;
        match &config.api_key {
            Some(key) => http_guard::validate_api_key(key)?,
            None if endpoint.locality() == EndpointLocality::Cloud => {
                return Err(RustyError::new(
                    ErrorKind::Configuration,
                    "api_key is required for a cloud endpoint",
                ));
            }
            None => {}
        }
        let client = http_guard::build_http_client(config.timeout)?;
        Ok(Self {
            config,
            endpoint,
            client,
        })
    }

    /// The validated endpoint this provider dials.
    #[must_use]
    pub const fn endpoint(&self) -> &ValidatedEndpoint {
        &self.endpoint
    }

    async fn complete_inner(&self, request: &CompletionRequest) -> Result<CompletionResponse> {
        request.validate()?;
        let body = encode_request(&self.config, request)?;
        let url = format!("{}/chat/completions", self.endpoint.base_url());
        #[cfg(feature = "tracing")]
        tracing::debug!(provider = %self.config.provider_id, model = %self.config.model, "sending chat completion");
        let mut builder = self.client.post(&url).json(&body);
        if let Some(key) = &self.config.api_key {
            builder = builder.bearer_auth(key.expose_secret());
        }
        let bytes = http_guard::send_json(builder, self.config.api_key.as_ref()).await?;
        let value = http_guard::parse_json_body(&bytes)?;
        if let Some(err) = http_guard::embedded_error(&value, self.config.api_key.as_ref()) {
            return Err(err);
        }
        decode_response(&self.config, &value)
    }
}

impl AiProvider for OpenAiCompatProvider {
    fn id(&self) -> &str {
        &self.config.provider_id
    }

    fn capabilities(&self) -> CapabilitySet {
        http_guard::build_capabilities(
            self.endpoint.locality(),
            self.config.supports_vision,
            self.config.supports_json_schema,
            self.config.supports_tools,
        )
    }

    fn complete<'a>(
        &'a self,
        request: &'a CompletionRequest,
    ) -> BoxFuture<'a, Result<CompletionResponse>> {
        Box::pin(self.complete_inner(request))
    }
}

fn capability_error(message: &str) -> RustyError {
    RustyError::new(ErrorKind::CapabilityUnavailable, message.to_string())
}

fn invalid(message: String) -> RustyError {
    RustyError::new(ErrorKind::InvalidInput, message)
}

/// Encodes a validated request into the chat-completions JSON
/// body. Features the config does not support are errors, never
/// silently dropped.
fn encode_request(config: &OpenAiCompatConfig, request: &CompletionRequest) -> Result<Value> {
    if !request.tools.is_empty() && !config.supports_tools {
        return Err(capability_error(
            "tool calling is disabled in this provider's config",
        ));
    }
    if let Some(spec) = &request.structured_output {
        if spec.require_native_grammar {
            return Err(capability_error(
                "grammar-constrained decoding is not supported by this provider",
            ));
        }
        if !config.supports_json_schema {
            return Err(capability_error(
                "JSON-schema response mode is disabled in this provider's config",
            ));
        }
    }
    let mut messages = Vec::with_capacity(request.messages.len());
    for message in &request.messages {
        messages.push(encode_message(config, message)?);
    }
    let mut body = json!({
        "model": config.model,
        "messages": messages,
        "stream": false,
    });
    if let Some(object) = body.as_object_mut() {
        if !request.tools.is_empty() {
            let tools: Vec<Value> = request
                .tools
                .iter()
                .map(|tool| {
                    json!({
                        "type": "function",
                        "function": {
                            "name": tool.name,
                            "description": tool.description,
                            "parameters": tool.input_schema,
                        }
                    })
                })
                .collect();
            object.insert("tools".to_string(), Value::Array(tools));
        }
        if let Some(spec) = &request.structured_output {
            object.insert(
                "response_format".to_string(),
                json!({
                    "type": "json_schema",
                    "json_schema": {
                        "name": spec.schema_name,
                        "schema": spec.json_schema,
                    }
                }),
            );
        }
        if let Some(max_tokens) = request.max_tokens {
            object.insert("max_tokens".to_string(), json!(max_tokens));
        }
        if let Some(temperature) = request.temperature {
            object.insert("temperature".to_string(), json!(temperature));
        }
    }
    Ok(body)
}

fn encode_message(config: &OpenAiCompatConfig, message: &Message) -> Result<Value> {
    match message.role {
        Role::Tool => {
            let Some(tool_call_id) = &message.tool_call_id else {
                return Err(invalid("tool message requires a tool_call_id".to_string()));
            };
            let mut text = String::new();
            for part in &message.parts {
                match part {
                    ContentPart::Text { text: part_text } => text.push_str(part_text),
                    ContentPart::Image { .. } | ContentPart::Audio { .. } => {
                        return Err(capability_error(
                            "non-text tool results are not supported by this provider",
                        ));
                    }
                    // ContentPart is non_exhaustive; unknown future
                    // parts must fail loudly, not vanish.
                    _ => {
                        return Err(capability_error("unsupported content part in tool message"));
                    }
                }
            }
            Ok(json!({
                "role": "tool",
                "tool_call_id": tool_call_id,
                "content": text,
            }))
        }
        Role::System | Role::User | Role::Assistant => {
            let role = match message.role {
                Role::System => "system",
                Role::User => "user",
                _ => "assistant",
            };
            if let [ContentPart::Text { text }] = message.parts.as_slice() {
                return Ok(json!({ "role": role, "content": text }));
            }
            let mut parts = Vec::with_capacity(message.parts.len());
            for part in &message.parts {
                parts.push(encode_part(config, part)?);
            }
            Ok(json!({ "role": role, "content": parts }))
        }
        _ => Err(capability_error("unsupported message role")),
    }
}

fn encode_part(config: &OpenAiCompatConfig, part: &ContentPart) -> Result<Value> {
    match part {
        ContentPart::Text { text } => Ok(json!({ "type": "text", "text": text })),
        ContentPart::Image { media_type, source } => {
            if !config.supports_vision {
                return Err(capability_error(
                    "image input is disabled in this provider's config",
                ));
            }
            http_guard::check_media("image/", media_type, source)?;
            let url = match source {
                MediaSource::Url(url) => url.clone(),
                MediaSource::Base64(payload) => {
                    format!("data:{media_type};base64,{payload}")
                }
                _ => return Err(capability_error("unsupported media source")),
            };
            Ok(json!({
                "type": "image_url",
                "image_url": { "url": url },
            }))
        }
        ContentPart::Audio { .. } => Err(capability_error(
            "audio input is not supported by this provider",
        )),
        _ => Err(capability_error("unsupported content part")),
    }
}

fn upstream(message: &str) -> RustyError {
    RustyError::new(ErrorKind::UpstreamFailure, message.to_string())
        .with_retryability(Retryability::NonRetryable)
}

/// Decodes a chat-completions response body. Tolerant of the
/// variations real compatible servers emit (content as string,
/// part array, or null; missing usage; several choices — the
/// first wins), strict about shapes that would otherwise smuggle
/// malformed tool calls downstream.
fn decode_response(config: &OpenAiCompatConfig, value: &Value) -> Result<CompletionResponse> {
    let choices = value
        .get("choices")
        .and_then(Value::as_array)
        .filter(|choices| !choices.is_empty())
        .ok_or_else(|| upstream("provider response contains no choices"))?;
    // Multiple choices: n=1 was requested, so extras are ignored
    // and the first choice is authoritative.
    let choice = &choices[0];
    let message = choice
        .get("message")
        .filter(|message| message.is_object())
        .ok_or_else(|| upstream("provider response choice contains no message"))?;

    let mut content = decode_content(message.get("content"));
    let refusal = message
        .get("refusal")
        .and_then(Value::as_str)
        .filter(|refusal| !refusal.is_empty());
    if content.is_empty()
        && let Some(refusal) = refusal
    {
        content = refusal.to_string();
    }

    let tool_calls = decode_tool_calls(message.get("tool_calls"))?;
    if content.is_empty() && tool_calls.is_empty() {
        return Err(upstream(
            "provider response contains neither content nor tool calls",
        ));
    }

    let finish_reason = match choice.get("finish_reason").and_then(Value::as_str) {
        Some("stop") => FinishReason::Stop,
        Some("length") => FinishReason::Length,
        Some("tool_calls" | "function_call") => FinishReason::ToolCalls,
        Some("content_filter") => FinishReason::ContentFiltered,
        Some(_) => FinishReason::Other,
        None if !tool_calls.is_empty() => FinishReason::ToolCalls,
        None => FinishReason::Stop,
    };
    let finish_reason = if refusal.is_some() {
        FinishReason::ContentFiltered
    } else {
        finish_reason
    };

    let model_id = value
        .get("model")
        .and_then(Value::as_str)
        .filter(|model| {
            !model.is_empty() && model.len() <= 256 && model.bytes().all(|b| b.is_ascii_graphic())
        })
        .unwrap_or(&config.model)
        .to_string();

    let origin = format!("{}/{}", config.provider_id, model_id);
    Ok(CompletionResponse {
        provider_id: config.provider_id.clone(),
        model_id,
        content: untrusted_ai_output(origin.clone(), content),
        tool_calls: tool_calls
            .into_iter()
            .map(|call| untrusted_ai_output(origin.clone(), call))
            .collect(),
        usage: decode_usage(value.get("usage")),
        finish_reason,
    })
}

/// Content may be a string, an array of parts, null, or absent.
fn decode_content(content: Option<&Value>) -> String {
    match content {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Array(parts)) => {
            let mut out = String::new();
            for part in parts {
                if part.get("type").and_then(Value::as_str) == Some("text")
                    && let Some(text) = part.get("text").and_then(Value::as_str)
                {
                    out.push_str(text);
                }
            }
            out
        }
        _ => String::new(),
    }
}

fn decode_tool_calls(raw: Option<&Value>) -> Result<Vec<ToolCall>> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    if raw.is_null() {
        return Ok(Vec::new());
    }
    let calls = raw
        .as_array()
        .ok_or_else(|| upstream("provider tool_calls is not an array"))?;
    if calls.len() > MAX_TOOL_CALLS {
        return Err(upstream("provider returned too many tool calls"));
    }
    let mut out = Vec::with_capacity(calls.len());
    for call in calls {
        let call_id = call
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| upstream("provider tool call is missing its id"))?;
        let function = call
            .get("function")
            .filter(|function| function.is_object())
            .ok_or_else(|| upstream("provider tool call is missing its function"))?;
        let name = function
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| upstream("provider tool call is missing its name"))?;
        // Arguments are normally a JSON string; some servers send
        // an object. Re-serialise the object form (bounded by the
        // response cap and the per-call cap checked below).
        let arguments_json = match function.get("arguments") {
            Some(Value::String(text)) => text.clone(),
            Some(Value::Null) | None => "{}".to_string(),
            Some(other) => serde_json::to_string(other)
                .map_err(|_| upstream("provider tool call arguments are not serialisable"))?,
        };
        http_guard::validate_decoded_tool_call(call_id, name, &arguments_json)?;
        out.push(ToolCall {
            call_id: call_id.to_string(),
            name: name.to_string(),
            arguments_json,
        });
    }
    Ok(out)
}

fn decode_usage(raw: Option<&Value>) -> Option<UsageMetrics> {
    let usage = raw?;
    let input = usage
        .get("prompt_tokens")
        .or_else(|| usage.get("input_tokens"))
        .and_then(Value::as_u64);
    let output = usage
        .get("completion_tokens")
        .or_else(|| usage.get("output_tokens"))
        .and_then(Value::as_u64);
    if input.is_none() && output.is_none() {
        return None;
    }
    Some(UsageMetrics {
        input_tokens: input.unwrap_or(0),
        output_tokens: output.unwrap_or(0),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusty_ai::{StructuredOutputSpec, ToolDefinition};

    fn cloud_config() -> OpenAiCompatConfig {
        OpenAiCompatConfig::cloud(
            "openai",
            "https://api.openai.com/v1",
            "gpt-test",
            SecretString::new("sk-test-secret"),
        )
    }

    fn text_request() -> CompletionRequest {
        CompletionRequest::new(vec![
            Message::text(Role::System, "be terse"),
            Message::text(Role::User, "hello"),
        ])
    }

    #[test]
    fn config_validation() {
        assert!(OpenAiCompatProvider::new(cloud_config()).is_ok());

        let mut config = cloud_config();
        config.api_key = None;
        assert!(
            OpenAiCompatProvider::new(config).is_err(),
            "cloud needs key"
        );

        let mut config = cloud_config();
        config.base_url = "http://api.openai.com/v1".to_string();
        assert!(
            OpenAiCompatProvider::new(config).is_err(),
            "plaintext cloud"
        );

        let mut config = cloud_config();
        config.model = "bad model".to_string();
        assert!(OpenAiCompatProvider::new(config).is_err());

        let mut config = cloud_config();
        config.provider_id = String::new();
        assert!(OpenAiCompatProvider::new(config).is_err());

        let mut config = cloud_config();
        config.api_key = Some(SecretString::new("key\r\nInjected: x"));
        assert!(OpenAiCompatProvider::new(config).is_err());

        let local = OpenAiCompatConfig::local_loopback(
            "ollama",
            "http://127.0.0.1:11434/v1",
            "llama-test",
            None,
        );
        let provider = OpenAiCompatProvider::new(local);
        assert!(provider.is_ok());
        if let Ok(provider) = provider {
            assert_eq!(provider.endpoint().locality(), EndpointLocality::Local);
            assert_eq!(provider.id(), "ollama");
        }
    }

    #[test]
    fn debug_never_leaks_api_key() -> Result<()> {
        let config = cloud_config();
        assert!(!format!("{config:?}").contains("sk-test-secret"));
        let provider = OpenAiCompatProvider::new(config)?;
        assert!(!format!("{provider:?}").contains("sk-test-secret"));
        Ok(())
    }

    #[test]
    fn encode_text_tools_and_structured() -> Result<()> {
        let mut request = text_request();
        request.tools = vec![ToolDefinition {
            name: "calc".to_string(),
            description: "adds".to_string(),
            input_schema: json!({"type": "object"}),
        }];
        request.structured_output = Some(StructuredOutputSpec {
            schema_name: "answer".to_string(),
            json_schema: json!({"type": "object"}),
            require_native_grammar: false,
        });
        request.max_tokens = Some(64);
        request.temperature = Some(0.5);
        let body = encode_request(&cloud_config(), &request)?;
        assert_eq!(body["model"], "gpt-test");
        assert_eq!(body["stream"], false);
        assert_eq!(body["messages"][0]["role"], "system");
        assert_eq!(body["messages"][1]["content"], "hello");
        assert_eq!(body["tools"][0]["function"]["name"], "calc");
        assert_eq!(body["response_format"]["type"], "json_schema");
        assert_eq!(body["response_format"]["json_schema"]["name"], "answer");
        assert_eq!(body["max_tokens"], 64);
        Ok(())
    }

    #[test]
    fn encode_rejects_unsupported_features() {
        let mut config = cloud_config();
        config.supports_tools = false;
        config.supports_json_schema = false;
        config.supports_vision = false;

        let mut request = text_request();
        request.tools = vec![ToolDefinition {
            name: "calc".to_string(),
            description: "adds".to_string(),
            input_schema: json!({"type": "object"}),
        }];
        assert_eq!(
            encode_request(&config, &request)
                .map(|_| ())
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::CapabilityUnavailable)
        );

        let mut request = text_request();
        request.structured_output = Some(StructuredOutputSpec {
            schema_name: "answer".to_string(),
            json_schema: json!({"type": "object"}),
            require_native_grammar: true,
        });
        assert!(
            encode_request(&cloud_config(), &request).is_err(),
            "grammar"
        );

        let audio = CompletionRequest::new(vec![Message {
            role: Role::User,
            parts: vec![ContentPart::Audio {
                media_type: "audio/wav".to_string(),
                source: MediaSource::Base64("aGVsbG8=".to_string()),
            }],
            tool_call_id: None,
        }]);
        assert_eq!(
            encode_request(&cloud_config(), &audio)
                .map(|_| ())
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::CapabilityUnavailable)
        );

        let image = CompletionRequest::new(vec![Message {
            role: Role::User,
            parts: vec![ContentPart::Image {
                media_type: "image/png".to_string(),
                source: MediaSource::Base64("aGVsbG8=".to_string()),
            }],
            tool_call_id: None,
        }]);
        assert!(encode_request(&config, &image).is_err(), "vision disabled");
    }

    #[test]
    fn encode_image_and_tool_message() -> Result<()> {
        let request = CompletionRequest::new(vec![
            Message {
                role: Role::User,
                parts: vec![
                    ContentPart::Text {
                        text: "what is this".to_string(),
                    },
                    ContentPart::Image {
                        media_type: "image/png".to_string(),
                        source: MediaSource::Base64("aGVsbG8=".to_string()),
                    },
                ],
                tool_call_id: None,
            },
            Message {
                role: Role::Tool,
                parts: vec![ContentPart::Text {
                    text: "42".to_string(),
                }],
                tool_call_id: Some("call_1".to_string()),
            },
        ]);
        let body = encode_request(&cloud_config(), &request)?;
        assert_eq!(
            body["messages"][0]["content"][1]["image_url"]["url"],
            "data:image/png;base64,aGVsbG8="
        );
        assert_eq!(body["messages"][1]["role"], "tool");
        assert_eq!(body["messages"][1]["tool_call_id"], "call_1");
        assert_eq!(body["messages"][1]["content"], "42");

        let orphan_tool = CompletionRequest::new(vec![Message::text(Role::Tool, "42")]);
        assert!(encode_request(&cloud_config(), &orphan_tool).is_err());
        Ok(())
    }

    #[test]
    fn decode_string_content_and_usage() -> Result<()> {
        let value = json!({
            "model": "gpt-test-1",
            "choices": [{
                "message": {"role": "assistant", "content": "hi there"},
                "finish_reason": "stop"
            }],
            "usage": {"prompt_tokens": 10, "completion_tokens": 3}
        });
        let response = decode_response(&cloud_config(), &value)?;
        assert_eq!(response.provider_id, "openai");
        assert_eq!(response.model_id, "gpt-test-1");
        assert_eq!(response.finish_reason, FinishReason::Stop);
        assert_eq!(
            response.usage,
            Some(UsageMetrics {
                input_tokens: 10,
                output_tokens: 3
            })
        );
        assert_eq!(
            response
                .content
                .into_unvalidated_for_audit("test assertion"),
            "hi there"
        );
        Ok(())
    }

    #[test]
    fn decode_part_array_null_content_and_tool_calls() -> Result<()> {
        let value = json!({
            "choices": [{
                "message": {
                    "content": null,
                    "tool_calls": [{
                        "id": "call_9",
                        "type": "function",
                        "function": {"name": "calc", "arguments": {"a": 1}}
                    }]
                },
                "finish_reason": "tool_calls"
            }]
        });
        let response = decode_response(&cloud_config(), &value)?;
        assert_eq!(response.model_id, "gpt-test", "falls back to config model");
        assert_eq!(response.finish_reason, FinishReason::ToolCalls);
        assert_eq!(response.usage, None);
        assert_eq!(response.tool_calls.len(), 1);
        let call = response
            .tool_calls
            .into_iter()
            .next()
            .map(|c| c.into_unvalidated_for_audit("test assertion"));
        assert_eq!(
            call,
            Some(ToolCall {
                call_id: "call_9".to_string(),
                name: "calc".to_string(),
                arguments_json: "{\"a\":1}".to_string(),
            })
        );

        let parts = json!({
            "choices": [{
                "message": {"content": [
                    {"type": "text", "text": "a"},
                    {"type": "image_url", "image_url": {"url": "https://x.example/i.png"}},
                    {"type": "text", "text": "b"}
                ]},
                "finish_reason": "length"
            }, {
                "message": {"content": "ignored second choice"},
                "finish_reason": "stop"
            }]
        });
        let response = decode_response(&cloud_config(), &parts)?;
        assert_eq!(response.finish_reason, FinishReason::Length);
        assert_eq!(
            response
                .content
                .into_unvalidated_for_audit("test assertion"),
            "ab"
        );
        Ok(())
    }

    #[test]
    fn decode_rejects_empty_and_malformed() {
        for value in [
            json!({}),
            json!({"choices": []}),
            json!({"choices": [{"message": {"content": ""}, "finish_reason": "stop"}]}),
            json!({"choices": [{"message": {"content": null}, "finish_reason": "content_filter"}]}),
            json!({"choices": [{"finish_reason": "stop"}]}),
            json!({"choices": [{"message": {"content": null, "tool_calls": [
                {"id": "", "function": {"name": "calc", "arguments": "{}"}}
            ]}}]}),
            json!({"choices": [{"message": {"content": null, "tool_calls": [
                {"id": "c1", "function": {"name": "Calc!", "arguments": "{}"}}
            ]}}]}),
            json!({"choices": [{"message": {"content": null, "tool_calls": "nope"}}]}),
        ] {
            let err = decode_response(&cloud_config(), &value);
            assert!(err.is_err(), "{value}");
            if let Err(err) = err {
                assert_eq!(err.kind(), ErrorKind::UpstreamFailure);
            }
        }
    }

    #[test]
    fn decode_finish_reasons_and_refusal() -> Result<()> {
        for (raw, expected) in [
            ("stop", FinishReason::Stop),
            ("length", FinishReason::Length),
            ("content_filter", FinishReason::ContentFiltered),
            ("function_call", FinishReason::ToolCalls),
            ("something_new", FinishReason::Other),
        ] {
            let value = json!({"choices": [{
                "message": {"content": "x"},
                "finish_reason": raw
            }]});
            assert_eq!(
                decode_response(&cloud_config(), &value)?.finish_reason,
                expected
            );
        }
        let refusal = json!({"choices": [{
            "message": {"content": null, "refusal": "I cannot help"},
            "finish_reason": "stop"
        }]});
        let response = decode_response(&cloud_config(), &refusal)?;
        assert_eq!(response.finish_reason, FinishReason::ContentFiltered);
        assert_eq!(
            response
                .content
                .into_unvalidated_for_audit("test assertion"),
            "I cannot help"
        );
        Ok(())
    }
}
