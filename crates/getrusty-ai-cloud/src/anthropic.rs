//! Anthropic Messages API provider.
//!
//! Speaks `POST {base_url}/v1/messages` with `x-api-key` and
//! `anthropic-version: 2023-06-01` headers. The endpoint is
//! HTTPS-only: there is deliberately no plaintext-loopback opt-in
//! here, because the API key is mandatory and must never cross a
//! plaintext socket; a loopback `https://` proxy is still accepted
//! (and classified local) for operators who terminate TLS locally.
//!
//! Structured JSON output uses Anthropic's native `output_config`
//! format only when explicitly enabled for a model known to support
//! it. Strict grammar-required requests remain rejected because this
//! provider does not claim the distinct grammar-constrained
//! capability. Temperature is limited to Anthropic's `0.0..=1.0`
//! range and rejected locally above it.
//!
//! Assistant messages preserve prior `tool_use` blocks, and
//! consecutive `tool_result` messages merge into one user turn as
//! the API requires.

use std::time::Duration;

use getrusty_ai::types::MAX_ID_BYTES;
use getrusty_ai::{
    AiProvider, BoxFuture, CompletionRequest, CompletionResponse, CompletionStream,
    CompletionStreamChunk, ContentPart, FinishReason, MediaSource, Message, Role, ToolCall,
    ToolDefinition, UsageMetrics,
};
use getrusty_core::{
    CapabilitySet, ErrorKind, Result, Retryability, RustyError, SecretString, ShutdownToken,
    untrusted_ai_output,
};
use serde_json::{Value, json};

use crate::http_guard::{self, DEFAULT_TIMEOUT, MAX_TOOL_CALLS, ValidatedEndpoint};

/// Default Anthropic API base URL (no path suffix; `/v1/messages`
/// is appended).
pub const DEFAULT_BASE_URL: &str = "https://api.anthropic.com";
/// Anthropic API version pinned by this provider.
pub const ANTHROPIC_VERSION: &str = "2023-06-01";
/// `max_tokens` sent when the request does not specify one
/// (the Messages API requires the field).
pub const DEFAULT_MAX_TOKENS: u32 = 4096;
/// Image media types the Messages API accepts.
const SUPPORTED_IMAGE_TYPES: [&str; 4] = ["image/jpeg", "image/png", "image/gif", "image/webp"];

/// Configuration for [`AnthropicProvider`].
///
/// Fields are public for adjustment after construction; every
/// field is validated by [`AnthropicProvider::new`]. The `Debug`
/// implementation is safe to log: the API key is a
/// [`SecretString`] and prints redacted.
#[derive(Debug, Clone)]
pub struct AnthropicConfig {
    /// Stable provider id reported to the router.
    pub provider_id: String,
    /// Base URL with no path suffix, for example
    /// `https://api.anthropic.com`. HTTPS only; no userinfo,
    /// query string, or fragment (see
    /// [`http_guard::validate_endpoint_url`]).
    pub base_url: String,
    /// Model identifier sent with every request.
    pub model: String,
    /// API key, sent as `x-api-key`. Always required.
    pub api_key: SecretString,
    /// Whole-request timeout, within
    /// [`http_guard::MIN_TIMEOUT`]..=[`http_guard::MAX_TIMEOUT`].
    pub timeout: Duration,
    /// Advertise and accept image input. Requests with images are
    /// rejected locally when this is `false`.
    pub supports_vision: bool,
    /// Advertise and accept native JSON-schema output. Enable only
    /// when the configured Anthropic model supports structured
    /// outputs; this does not enable the separate strict grammar
    /// capability.
    pub supports_json_schema: bool,
}

impl AnthropicConfig {
    /// Config for the public Anthropic API with the given model
    /// and key. Provider id defaults to `"anthropic"` and vision
    /// to supported; adjust fields before constructing the
    /// provider if your model differs.
    #[must_use]
    pub fn new(model: impl Into<String>, api_key: SecretString) -> Self {
        Self {
            provider_id: "anthropic".to_string(),
            base_url: DEFAULT_BASE_URL.to_string(),
            model: model.into(),
            api_key,
            timeout: DEFAULT_TIMEOUT,
            supports_vision: true,
            supports_json_schema: false,
        }
    }
}

/// An [`AiProvider`] backed by the Anthropic Messages API.
///
/// Construction validates the whole config and builds the guarded
/// HTTP client (redirects and proxies disabled, bounded timeout);
/// a constructed provider is always safe to call.
pub struct AnthropicProvider {
    config: AnthropicConfig,
    endpoint: ValidatedEndpoint,
    client: reqwest::Client,
}

impl std::fmt::Debug for AnthropicProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnthropicProvider")
            .field("config", &self.config)
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

impl AnthropicProvider {
    /// Validates `config` and builds the provider.
    ///
    /// # Errors
    /// Returns [`ErrorKind::Configuration`] if the provider id or
    /// model is empty/overlong/contains whitespace or control
    /// characters, the base URL is not a canonical HTTPS endpoint,
    /// the API key is empty or contains whitespace
    /// (header-injection defence), or the timeout is out of
    /// bounds.
    pub fn new(config: AnthropicConfig) -> Result<Self> {
        http_guard::validate_label("provider_id", &config.provider_id, MAX_ID_BYTES)?;
        http_guard::validate_label("model", &config.model, 256)?;
        // No plaintext opt-in: the key is mandatory and must never
        // cross an unencrypted socket, loopback included.
        let endpoint = http_guard::validate_endpoint_url(&config.base_url, false)?;
        http_guard::validate_api_key(&config.api_key)?;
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
        let url = format!("{}/v1/messages", self.endpoint.base_url());
        #[cfg(feature = "tracing")]
        tracing::debug!(provider = %self.config.provider_id, model = %self.config.model, "sending messages request");
        let builder = self
            .client
            .post(&url)
            .header("x-api-key", self.config.api_key.expose_secret())
            .header("anthropic-version", ANTHROPIC_VERSION)
            .json(&body);
        let bytes = http_guard::send_json(builder, Some(&self.config.api_key)).await?;
        let value = http_guard::parse_json_body(&bytes)?;
        if let Some(err) = http_guard::embedded_error(&value, Some(&self.config.api_key)) {
            return Err(err);
        }
        decode_response(&self.config, &value)
    }

    async fn stream_inner(
        &self,
        request: &CompletionRequest,
        shutdown: ShutdownToken,
    ) -> Result<Box<dyn CompletionStream>> {
        request.validate()?;
        if !request.tools.is_empty() {
            return Err(capability_error(
                "streaming tool-use deltas are not supported by this provider",
            ));
        }
        if shutdown.is_cancelled() {
            return Err(RustyError::new(
                ErrorKind::Cancelled,
                "provider streaming was cancelled before the request",
            ));
        }
        let mut body = encode_request(&self.config, request)?;
        if let Some(object) = body.as_object_mut() {
            object.insert("stream".to_string(), Value::Bool(true));
        }
        let url = format!("{}/v1/messages", self.endpoint.base_url());
        let builder = self
            .client
            .post(&url)
            .header("x-api-key", self.config.api_key.expose_secret())
            .header("anthropic-version", ANTHROPIC_VERSION)
            .json(&body);
        let response = http_guard::send_sse(builder, Some(&self.config.api_key)).await?;
        Ok(Box::new(AnthropicSseStream {
            reader: http_guard::SseReader::new(response, shutdown),
            provider_id: self.config.provider_id.clone(),
            model_id: self.config.model.clone(),
            input_tokens: None,
            output_tokens: None,
            finish_reason: None,
            finished: false,
        }))
    }
}

impl AiProvider for AnthropicProvider {
    fn id(&self) -> &str {
        &self.config.provider_id
    }

    fn capabilities(&self) -> CapabilitySet {
        // Tool calling is native; JSON-schema/grammar modes are
        // not implemented and are advertised unavailable.
        http_guard::build_capabilities(
            self.endpoint.locality(),
            self.config.supports_vision,
            self.config.supports_json_schema,
            true,
        )
    }

    fn complete<'a>(
        &'a self,
        request: &'a CompletionRequest,
    ) -> BoxFuture<'a, Result<CompletionResponse>> {
        Box::pin(self.complete_inner(request))
    }

    fn stream<'a>(
        &'a self,
        request: &'a CompletionRequest,
        shutdown: ShutdownToken,
    ) -> BoxFuture<'a, Result<Box<dyn CompletionStream>>> {
        Box::pin(async move { self.stream_inner(request, shutdown).await })
    }
}

struct AnthropicSseStream {
    reader: http_guard::SseReader,
    provider_id: String,
    model_id: String,
    input_tokens: Option<u64>,
    output_tokens: Option<u64>,
    finish_reason: Option<FinishReason>,
    finished: bool,
}

impl CompletionStream for AnthropicSseStream {
    fn next(&mut self) -> BoxFuture<'_, Result<Option<CompletionStreamChunk>>> {
        Box::pin(async move {
            if self.finished {
                return Ok(None);
            }
            loop {
                let Some(event) = self.reader.next_event().await? else {
                    return Err(upstream("Anthropic SSE stream ended before message_stop"));
                };
                if let Some(update) = self.decode_event(&event)? {
                    return Ok(Some(update));
                }
                if self.finished {
                    return Ok(None);
                }
            }
        })
    }
}

impl AnthropicSseStream {
    fn decode_event(
        &mut self,
        event: &http_guard::SseEvent,
    ) -> Result<Option<CompletionStreamChunk>> {
        let value: Value = serde_json::from_str(&event.data)
            .map_err(|_| upstream("Anthropic SSE event is not valid JSON"))?;
        let kind = value
            .get("type")
            .and_then(Value::as_str)
            .or(event.event.as_deref());
        match kind {
            Some("error") => Err(upstream("Anthropic returned an error during streaming")),
            Some("message_start") => Ok(self.message_start(&value)),
            Some("content_block_delta") => self.content_delta(&value),
            Some("message_delta") => Ok(self.message_delta(&value)),
            Some("message_stop") => {
                if self.finish_reason.is_none() {
                    return Err(upstream("Anthropic stream ended without a stop reason"));
                }
                self.finished = true;
                Ok(None)
            }
            Some("content_block_start")
                if value
                    .get("content_block")
                    .and_then(|block| block.get("type"))
                    .and_then(Value::as_str)
                    == Some("tool_use") =>
            {
                Err(upstream(
                    "provider emitted a tool-use block, which is not supported by this stream API",
                ))
            }
            Some(_) | None => Ok(None),
        }
    }

    fn message_start(&mut self, value: &Value) -> Option<CompletionStreamChunk> {
        self.input_tokens = value
            .get("message")
            .and_then(|message| message.get("usage"))
            .and_then(|usage| usage.get("input_tokens"))
            .and_then(Value::as_u64);
        self.input_tokens.map(|input_tokens| CompletionStreamChunk {
            delta: None,
            usage: Some(UsageMetrics {
                input_tokens,
                output_tokens: 0,
            }),
            finish_reason: None,
        })
    }

    fn content_delta(&self, value: &Value) -> Result<Option<CompletionStreamChunk>> {
        let delta = value.get("delta");
        if delta
            .and_then(|delta| delta.get("type"))
            .and_then(Value::as_str)
            == Some("input_json_delta")
        {
            return Err(upstream(
                "provider emitted tool-input deltas, which are not supported by this stream API",
            ));
        }
        let text = delta
            .filter(|delta| delta.get("type").and_then(Value::as_str) == Some("text_delta"))
            .and_then(|delta| delta.get("text"))
            .and_then(Value::as_str)
            .filter(|text| !text.is_empty());
        Ok(text.map(|text| CompletionStreamChunk {
            delta: Some(untrusted_ai_output(
                format!("{}/{}", self.provider_id, self.model_id),
                text.to_string(),
            )),
            usage: None,
            finish_reason: None,
        }))
    }

    fn message_delta(&mut self, value: &Value) -> Option<CompletionStreamChunk> {
        if let Some(reason) = value
            .get("delta")
            .and_then(|delta| delta.get("stop_reason"))
            .and_then(Value::as_str)
        {
            self.finish_reason = Some(decode_finish_reason(reason));
        }
        self.output_tokens = value
            .get("usage")
            .and_then(|usage| usage.get("output_tokens"))
            .and_then(Value::as_u64)
            .or(self.output_tokens);
        if self.finish_reason.is_none()
            && self.input_tokens.is_none()
            && self.output_tokens.is_none()
        {
            return None;
        }
        Some(CompletionStreamChunk {
            delta: None,
            usage: stream_usage(self.input_tokens, self.output_tokens),
            finish_reason: self.finish_reason,
        })
    }
}

fn decode_finish_reason(reason: &str) -> FinishReason {
    match reason {
        "end_turn" | "stop_sequence" => FinishReason::Stop,
        "max_tokens" => FinishReason::Length,
        "tool_use" => FinishReason::ToolCalls,
        "refusal" => FinishReason::ContentFiltered,
        _ => FinishReason::Other,
    }
}

fn stream_usage(input_tokens: Option<u64>, output_tokens: Option<u64>) -> Option<UsageMetrics> {
    if input_tokens.is_none() && output_tokens.is_none() {
        return None;
    }
    Some(UsageMetrics {
        input_tokens: input_tokens.unwrap_or(0),
        output_tokens: output_tokens.unwrap_or(0),
    })
}

fn capability_error(message: &str) -> RustyError {
    RustyError::new(ErrorKind::CapabilityUnavailable, message.to_string())
}

fn invalid(message: String) -> RustyError {
    RustyError::new(ErrorKind::InvalidInput, message)
}

/// Encodes a validated request into the Messages API JSON body.
/// System text is hoisted into the top-level `system` field;
/// consecutive tool messages merge into one user turn of
/// `tool_result` blocks. Unsupported features are errors, never
/// silently dropped.
fn encode_request(config: &AnthropicConfig, request: &CompletionRequest) -> Result<Value> {
    request.validate()?;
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
    if let Some(temperature) = request.temperature
        && temperature > 1.0
    {
        return Err(invalid(format!(
            "temperature {temperature} exceeds the Anthropic maximum of 1.0"
        )));
    }

    let mut system_parts: Vec<String> = Vec::new();
    let mut messages: Vec<Value> = Vec::new();
    // Pending tool_result blocks, flushed as one user turn when a
    // non-tool message arrives (or at the end).
    let mut pending_tool_results: Vec<Value> = Vec::new();
    let flush_tool_results = |messages: &mut Vec<Value>, pending: &mut Vec<Value>| {
        if !pending.is_empty() {
            messages.push(json!({
                "role": "user",
                "content": std::mem::take(pending),
            }));
        }
    };

    for message in &request.messages {
        match message.role {
            Role::System => {
                for part in &message.parts {
                    match part {
                        ContentPart::Text { text } => {
                            if !text.is_empty() {
                                system_parts.push(text.clone());
                            }
                        }
                        _ => {
                            return Err(capability_error(
                                "non-text system content is not supported by the Anthropic provider",
                            ));
                        }
                    }
                }
            }
            Role::Tool => {
                pending_tool_results.push(encode_tool_result(message)?);
            }
            Role::User | Role::Assistant => {
                flush_tool_results(&mut messages, &mut pending_tool_results);
                messages.push(encode_turn(config, message)?);
            }
            _ => return Err(capability_error("unsupported message role")),
        }
    }
    flush_tool_results(&mut messages, &mut pending_tool_results);
    if messages.is_empty() {
        return Err(invalid(
            "request contains no user, assistant, or tool messages".to_string(),
        ));
    }

    let mut body = json!({
        "model": config.model,
        "max_tokens": request.max_tokens.unwrap_or(DEFAULT_MAX_TOKENS),
        "messages": messages,
    });
    if let Some(object) = body.as_object_mut() {
        if !system_parts.is_empty() {
            object.insert("system".to_string(), json!(system_parts.join("\n\n")));
        }
        if !request.tools.is_empty() {
            object.insert(
                "tools".to_string(),
                Value::Array(encode_tool_definitions(&request.tools)),
            );
        }
        if let Some(spec) = &request.structured_output {
            object.insert(
                "output_config".to_string(),
                json!({
                    "format": {
                        "type": "json_schema",
                        "schema": spec.json_schema,
                    }
                }),
            );
        }
        if let Some(temperature) = request.temperature {
            object.insert("temperature".to_string(), json!(temperature));
        }
    }
    Ok(body)
}

fn encode_tool_definitions(tools: &[ToolDefinition]) -> Vec<Value> {
    tools
        .iter()
        .map(|tool| {
            json!({
                "name": tool.name,
                "description": tool.description,
                "input_schema": tool.input_schema,
            })
        })
        .collect()
}

fn encode_tool_result(message: &Message) -> Result<Value> {
    let Some(tool_call_id) = &message.tool_call_id else {
        return Err(invalid("tool message requires a tool_call_id".to_string()));
    };
    let mut text = String::new();
    for part in &message.parts {
        match part {
            ContentPart::Text { text: part_text } => text.push_str(part_text),
            _ => {
                return Err(capability_error(
                    "non-text tool results are not supported by the Anthropic provider",
                ));
            }
        }
    }
    Ok(json!({
        "type": "tool_result",
        "tool_use_id": tool_call_id,
        "content": text,
    }))
}

fn encode_turn(config: &AnthropicConfig, message: &Message) -> Result<Value> {
    let role = if message.role == Role::User {
        "user"
    } else {
        "assistant"
    };
    let mut blocks = Vec::with_capacity(message.parts.len());
    for part in &message.parts {
        match part {
            ContentPart::Text { text } => {
                // The Messages API rejects empty text blocks.
                if !text.is_empty() {
                    blocks.push(json!({ "type": "text", "text": text }));
                }
            }
            ContentPart::Image { media_type, source } => {
                if message.role != Role::User {
                    return Err(capability_error(
                        "images are only supported in user messages",
                    ));
                }
                if !config.supports_vision {
                    return Err(capability_error(
                        "image input is disabled in this provider's config",
                    ));
                }
                blocks.push(encode_image(media_type, source)?);
            }
            ContentPart::Audio { .. } => {
                return Err(capability_error(
                    "audio input is not supported by the Anthropic provider",
                ));
            }
            _ => return Err(capability_error("unsupported content part")),
        }
    }
    if message.role == Role::Assistant {
        for call in &message.tool_calls {
            let input = serde_json::from_str::<Value>(&call.arguments_json).map_err(|error| {
                invalid(format!(
                    "assistant tool call '{}' has invalid JSON arguments: {error}",
                    call.call_id
                ))
            })?;
            blocks.push(json!({
                "type": "tool_use",
                "id": call.call_id,
                "name": call.name,
                "input": input,
            }));
        }
    }
    if blocks.is_empty() {
        return Err(invalid(format!(
            "{role} message contains no encodable content"
        )));
    }
    Ok(json!({ "role": role, "content": blocks }))
}

fn encode_image(media_type: &str, source: &MediaSource) -> Result<Value> {
    http_guard::check_media("image/", media_type, source)?;
    if !SUPPORTED_IMAGE_TYPES.contains(&media_type) {
        return Err(capability_error(
            "image media_type is not one of image/jpeg, image/png, image/gif, image/webp",
        ));
    }
    let source_json = match source {
        MediaSource::Base64(payload) => json!({
            "type": "base64",
            "media_type": media_type,
            "data": payload,
        }),
        MediaSource::Url(url) if url.starts_with("https://") => json!({
            "type": "url",
            "url": url,
        }),
        MediaSource::Url(url) => {
            // data: URI — parse strictly and require the embedded
            // media type to match the part's declared type, so the
            // two can never disagree downstream.
            let Some(rest) = url.strip_prefix("data:") else {
                return Err(invalid("media URL must use https:// or data:".to_string()));
            };
            let Some((embedded_type, payload)) = rest.split_once(";base64,") else {
                return Err(invalid(
                    "data: media URL must have the form data:<media_type>;base64,<payload>"
                        .to_string(),
                ));
            };
            if embedded_type != media_type {
                return Err(invalid(
                    "data: media URL media_type does not match the content part".to_string(),
                ));
            }
            if payload.is_empty()
                || !payload
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
            {
                return Err(invalid(
                    "data: media URL payload is not valid base64".to_string(),
                ));
            }
            json!({
                "type": "base64",
                "media_type": media_type,
                "data": payload,
            })
        }
        _ => return Err(capability_error("unsupported media source")),
    };
    Ok(json!({ "type": "image", "source": source_json }))
}

fn upstream(message: &str) -> RustyError {
    RustyError::new(ErrorKind::UpstreamFailure, message.to_string())
        .with_retryability(Retryability::NonRetryable)
}

/// Decodes a Messages API response body. Unknown content blocks
/// are ignored (the API adds block types over time), but text and
/// tool extraction are bounded and shape-validated, and a response
/// with neither text nor tool calls is an upstream failure.
fn decode_response(config: &AnthropicConfig, value: &Value) -> Result<CompletionResponse> {
    let blocks = value
        .get("content")
        .and_then(Value::as_array)
        .ok_or_else(|| upstream("provider response contains no content array"))?;
    let mut content = String::new();
    let mut tool_calls: Vec<ToolCall> = Vec::new();
    for block in blocks {
        match block.get("type").and_then(Value::as_str) {
            Some("text") => {
                if let Some(text) = block.get("text").and_then(Value::as_str) {
                    content.push_str(text);
                }
            }
            Some("tool_use") => {
                if tool_calls.len() >= MAX_TOOL_CALLS {
                    return Err(upstream("provider returned too many tool calls"));
                }
                let call_id = block
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| upstream("provider tool_use block is missing its id"))?;
                let name = block
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| upstream("provider tool_use block is missing its name"))?;
                let arguments_json = match block.get("input") {
                    Some(Value::Null) | None => "{}".to_string(),
                    Some(input) => serde_json::to_string(input)
                        .map_err(|_| upstream("provider tool_use input is not serialisable"))?,
                };
                http_guard::validate_decoded_tool_call(call_id, name, &arguments_json)?;
                tool_calls.push(ToolCall {
                    call_id: call_id.to_string(),
                    name: name.to_string(),
                    arguments_json,
                });
            }
            // thinking, redacted_thinking, server tool blocks, and
            // future block types: not model text for the caller.
            _ => {}
        }
    }
    if content.is_empty() && tool_calls.is_empty() {
        return Err(upstream(
            "provider response contains neither text nor tool calls",
        ));
    }
    let finish_reason = match value.get("stop_reason").and_then(Value::as_str) {
        Some("end_turn" | "stop_sequence") => FinishReason::Stop,
        Some("max_tokens") => FinishReason::Length,
        Some("tool_use") => FinishReason::ToolCalls,
        Some("refusal") => FinishReason::ContentFiltered,
        Some(_) => FinishReason::Other,
        None if !tool_calls.is_empty() => FinishReason::ToolCalls,
        None => FinishReason::Stop,
    };
    let model_id = value
        .get("model")
        .and_then(Value::as_str)
        .filter(|model| {
            !model.is_empty() && model.len() <= 256 && model.bytes().all(|b| b.is_ascii_graphic())
        })
        .unwrap_or(&config.model)
        .to_string();
    let usage = value.get("usage").and_then(|usage| {
        let input = usage.get("input_tokens").and_then(Value::as_u64);
        let output = usage.get("output_tokens").and_then(Value::as_u64);
        if input.is_none() && output.is_none() {
            None
        } else {
            Some(UsageMetrics {
                input_tokens: input.unwrap_or(0),
                output_tokens: output.unwrap_or(0),
            })
        }
    });
    let origin = format!("{}/{}", config.provider_id, model_id);
    Ok(CompletionResponse {
        provider_id: config.provider_id.clone(),
        model_id,
        content: untrusted_ai_output(origin.clone(), content),
        tool_calls: tool_calls
            .into_iter()
            .map(|call| untrusted_ai_output(origin.clone(), call))
            .collect(),
        usage,
        finish_reason,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use getrusty_ai::StructuredOutputSpec;
    use getrusty_core::CapabilityId;

    fn config() -> AnthropicConfig {
        AnthropicConfig::new("claude-test", SecretString::new("sk-ant-secret"))
    }

    #[test]
    fn config_validation() {
        assert!(AnthropicProvider::new(config()).is_ok());
        assert_eq!(config().base_url, DEFAULT_BASE_URL);

        let mut bad = config();
        bad.base_url = "http://api.anthropic.com".to_string();
        assert!(AnthropicProvider::new(bad).is_err(), "plaintext");

        let mut bad = config();
        bad.base_url = "http://127.0.0.1:8080".to_string();
        assert!(
            AnthropicProvider::new(bad).is_err(),
            "no plaintext loopback opt-in for Anthropic"
        );

        let mut bad = config();
        bad.api_key = SecretString::new("");
        assert!(AnthropicProvider::new(bad).is_err());

        let mut bad = config();
        bad.model = "bad model".to_string();
        assert!(AnthropicProvider::new(bad).is_err());

        // HTTPS loopback proxy is allowed and classified local.
        let mut proxied = config();
        proxied.base_url = "https://127.0.0.1:8443".to_string();
        let provider = AnthropicProvider::new(proxied);
        assert!(provider.is_ok());
        if let Ok(provider) = provider {
            assert_eq!(
                provider.endpoint().locality(),
                http_guard::EndpointLocality::Local
            );
        }
    }

    #[test]
    fn debug_never_leaks_api_key() -> Result<()> {
        assert!(!format!("{:?}", config()).contains("sk-ant-secret"));
        let provider = AnthropicProvider::new(config())?;
        assert!(!format!("{provider:?}").contains("sk-ant-secret"));
        Ok(())
    }

    #[test]
    fn encode_hoists_system_and_merges_tool_results() -> Result<()> {
        let request = CompletionRequest::new(vec![
            Message::text(Role::System, "be terse"),
            Message::text(Role::System, "cite sources"),
            Message::text(Role::User, "weather?"),
            Message::assistant_tool_calls(vec![
                ToolCall {
                    call_id: "toolu_1".to_string(),
                    name: "weather".to_string(),
                    arguments_json: "{}".to_string(),
                },
                ToolCall {
                    call_id: "toolu_2".to_string(),
                    name: "temperature".to_string(),
                    arguments_json: "{}".to_string(),
                },
            ]),
            Message {
                role: Role::Tool,
                parts: vec![ContentPart::Text {
                    text: "sunny".to_string(),
                }],
                tool_call_id: Some("toolu_1".to_string()),
                tool_calls: Vec::new(),
            },
            Message {
                role: Role::Tool,
                parts: vec![ContentPart::Text {
                    text: "21C".to_string(),
                }],
                tool_call_id: Some("toolu_2".to_string()),
                tool_calls: Vec::new(),
            },
            Message::text(Role::Assistant, "checking"),
        ]);
        let body = encode_request(&config(), &request)?;
        assert_eq!(body["system"], "be terse\n\ncite sources");
        assert_eq!(body["max_tokens"], DEFAULT_MAX_TOKENS);
        assert_eq!(body["messages"][0]["role"], "user");
        assert_eq!(body["messages"][1]["role"], "assistant");
        assert_eq!(body["messages"][1]["content"][0]["type"], "tool_use");
        // Two consecutive tool messages merge into one user turn.
        assert_eq!(body["messages"][2]["role"], "user");
        assert_eq!(body["messages"][2]["content"][0]["type"], "tool_result");
        assert_eq!(body["messages"][2]["content"][0]["tool_use_id"], "toolu_1");
        assert_eq!(body["messages"][2]["content"][1]["tool_use_id"], "toolu_2");
        assert_eq!(body["messages"][3]["role"], "assistant");
        assert_eq!(body["messages"][3]["content"][0]["type"], "text");
        Ok(())
    }

    #[test]
    fn encodes_assistant_tool_use_history() -> Result<()> {
        let request = CompletionRequest::new(vec![
            Message::text(Role::User, "count words"),
            Message::assistant_tool_calls(vec![ToolCall {
                call_id: "toolu_1".to_string(),
                name: "wordcount".to_string(),
                arguments_json: r#"{"text":"hello world"}"#.to_string(),
            }]),
            Message {
                role: Role::Tool,
                parts: vec![ContentPart::Text {
                    text: r#"{"words":2}"#.to_string(),
                }],
                tool_call_id: Some("toolu_1".to_string()),
                tool_calls: Vec::new(),
            },
        ]);
        let body = encode_request(&config(), &request)?;
        assert_eq!(body["messages"][1]["role"], "assistant");
        assert_eq!(body["messages"][1]["content"][0]["type"], "tool_use");
        assert_eq!(body["messages"][1]["content"][0]["id"], "toolu_1");
        assert_eq!(
            body["messages"][1]["content"][0]["input"]["text"],
            "hello world"
        );
        assert_eq!(body["messages"][2]["role"], "user");
        assert_eq!(body["messages"][2]["content"][0]["type"], "tool_result");
        Ok(())
    }

    #[test]
    fn supports_opt_in_json_schema_but_rejects_strict_grammar() -> Result<()> {
        let mut configured = config();
        configured.supports_json_schema = true;
        let provider = AnthropicProvider::new(configured.clone())?;
        let json_schema = CapabilityId::parse(getrusty_ai::provider::caps::JSON_SCHEMA)?;
        assert!(
            provider
                .capabilities()
                .get(&json_schema)
                .is_some_and(|cap| cap.status.is_usable())
        );

        let mut request =
            CompletionRequest::new(vec![Message::text(Role::User, "respond as JSON")]);
        request.structured_output = Some(StructuredOutputSpec {
            schema_name: "answer".to_string(),
            json_schema: json!({"type": "object", "properties": {"answer": {"type": "string"}}}),
            require_native_grammar: false,
        });
        let body = encode_request(&configured, &request)?;
        assert_eq!(body["output_config"]["format"]["type"], "json_schema");
        assert_eq!(body["output_config"]["format"]["schema"]["type"], "object");

        if let Some(spec) = request.structured_output.as_mut() {
            spec.require_native_grammar = true;
        }
        assert_eq!(
            encode_request(&configured, &request)
                .err()
                .map(|error| error.kind()),
            Some(ErrorKind::CapabilityUnavailable)
        );
        Ok(())
    }

    #[tokio::test]
    async fn decodes_bounded_anthropic_sse_updates() -> Result<()> {
        let body = concat!(
            "event: message_start\n",
            "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":4}}}\n\n",
            "event: content_block_delta\n",
            "data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"hello\"}}\n\n",
            "event: message_delta\n",
            "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":2}}\n\n",
            "event: message_stop\n",
            "data: {\"type\":\"message_stop\"}\n\n",
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0")
            .map_err(|error| RustyError::new(ErrorKind::Internal, format!("bind: {error}")))?;
        let address = listener
            .local_addr()
            .map_err(|error| RustyError::new(ErrorKind::Internal, format!("address: {error}")))?;
        let handle = std::thread::spawn(move || {
            if let Ok((mut client, _)) = listener.accept() {
                let mut request = [0_u8; 1024];
                let _ = std::io::Read::read(&mut client, &mut request);
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = std::io::Write::write_all(&mut client, response.as_bytes());
            }
        });
        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .map_err(|error| RustyError::new(ErrorKind::Internal, error.to_string()))?;
        let response = client
            .get(format!("http://{address}"))
            .send()
            .await
            .map_err(|error| RustyError::new(ErrorKind::Internal, error.to_string()))?;
        let controller = getrusty_core::ShutdownController::new();
        let mut stream = AnthropicSseStream {
            reader: http_guard::SseReader::new(response, controller.token()),
            provider_id: "anthropic-test".to_string(),
            model_id: "claude-test".to_string(),
            input_tokens: None,
            output_tokens: None,
            finish_reason: None,
            finished: false,
        };

        let usage = stream
            .next()
            .await?
            .ok_or_else(|| RustyError::new(ErrorKind::Internal, "missing initial usage"))?;
        assert_eq!(
            usage.usage,
            Some(UsageMetrics {
                input_tokens: 4,
                output_tokens: 0,
            })
        );
        let delta = stream
            .next()
            .await?
            .ok_or_else(|| RustyError::new(ErrorKind::Internal, "missing text delta"))?;
        let text = delta
            .delta
            .ok_or_else(|| RustyError::new(ErrorKind::Internal, "missing tainted text"))?
            .validate_with(Ok::<String, String>)?;
        assert_eq!(text.get(), "hello");
        let finish = stream
            .next()
            .await?
            .ok_or_else(|| RustyError::new(ErrorKind::Internal, "missing finish event"))?;
        assert_eq!(finish.finish_reason, Some(FinishReason::Stop));
        assert_eq!(
            finish.usage,
            Some(UsageMetrics {
                input_tokens: 4,
                output_tokens: 2,
            })
        );
        assert!(stream.next().await?.is_none());
        handle
            .join()
            .map_err(|_| RustyError::new(ErrorKind::Internal, "SSE server thread panicked"))?;
        Ok(())
    }

    #[test]
    fn encode_tools_and_defaults() -> Result<()> {
        let mut request = CompletionRequest::new(vec![Message::text(Role::User, "hi")]);
        request.tools = vec![ToolDefinition {
            name: "calc".to_string(),
            description: "adds".to_string(),
            input_schema: json!({"type": "object"}),
        }];
        request.max_tokens = Some(128);
        request.temperature = Some(1.0);
        let body = encode_request(&config(), &request)?;
        assert_eq!(body["tools"][0]["name"], "calc");
        assert_eq!(body["tools"][0]["input_schema"]["type"], "object");
        assert_eq!(body["max_tokens"], 128);
        assert!(body.get("system").is_none());
        Ok(())
    }

    #[test]
    fn encode_rejects_unsupported_features() {
        let mut structured = CompletionRequest::new(vec![Message::text(Role::User, "hi")]);
        structured.structured_output = Some(StructuredOutputSpec {
            schema_name: "answer".to_string(),
            json_schema: json!({"type": "object"}),
            require_native_grammar: false,
        });
        assert_eq!(
            encode_request(&config(), &structured)
                .map(|_| ())
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::CapabilityUnavailable)
        );

        let mut hot = CompletionRequest::new(vec![Message::text(Role::User, "hi")]);
        hot.temperature = Some(1.5);
        assert_eq!(
            encode_request(&config(), &hot)
                .map(|_| ())
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::InvalidInput)
        );

        let system_image = CompletionRequest::new(vec![
            Message {
                role: Role::System,
                parts: vec![ContentPart::Image {
                    media_type: "image/png".to_string(),
                    source: MediaSource::Base64("aGVsbG8=".to_string()),
                }],
                tool_call_id: None,
                tool_calls: Vec::new(),
            },
            Message::text(Role::User, "hi"),
        ]);
        assert!(encode_request(&config(), &system_image).is_err());

        let audio = CompletionRequest::new(vec![Message {
            role: Role::User,
            parts: vec![ContentPart::Audio {
                media_type: "audio/wav".to_string(),
                source: MediaSource::Base64("aGVsbG8=".to_string()),
            }],
            tool_call_id: None,
            tool_calls: Vec::new(),
        }]);
        assert!(encode_request(&config(), &audio).is_err());

        let orphan_tool = CompletionRequest::new(vec![Message::text(Role::Tool, "42")]);
        assert!(encode_request(&config(), &orphan_tool).is_err());

        let system_only = CompletionRequest::new(vec![Message::text(Role::System, "only system")]);
        assert!(encode_request(&config(), &system_only).is_err());
    }

    #[test]
    fn encode_images() -> Result<()> {
        let image_request = |source: MediaSource| {
            CompletionRequest::new(vec![Message {
                role: Role::User,
                parts: vec![ContentPart::Image {
                    media_type: "image/png".to_string(),
                    source,
                }],
                tool_call_id: None,
                tool_calls: Vec::new(),
            }])
        };
        let body = encode_request(
            &config(),
            &image_request(MediaSource::Base64("aGVsbG8=".to_string())),
        )?;
        assert_eq!(
            body["messages"][0]["content"][0]["source"]["type"],
            "base64"
        );
        assert_eq!(
            body["messages"][0]["content"][0]["source"]["data"],
            "aGVsbG8="
        );

        let body = encode_request(
            &config(),
            &image_request(MediaSource::Url("https://example.com/a.png".to_string())),
        )?;
        assert_eq!(body["messages"][0]["content"][0]["source"]["type"], "url");

        let body = encode_request(
            &config(),
            &image_request(MediaSource::Url(
                "data:image/png;base64,aGVsbG8=".to_string(),
            )),
        )?;
        assert_eq!(
            body["messages"][0]["content"][0]["source"]["data"],
            "aGVsbG8="
        );

        // Mismatched embedded media type is rejected.
        assert!(
            encode_request(
                &config(),
                &image_request(MediaSource::Url(
                    "data:image/jpeg;base64,aGVsbG8=".to_string(),
                )),
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn decode_text_tool_use_and_usage() -> Result<()> {
        let value = json!({
            "model": "claude-test-1",
            "content": [
                {"type": "thinking", "thinking": "ignored"},
                {"type": "text", "text": "using a tool"},
                {"type": "tool_use", "id": "toolu_1", "name": "calc", "input": {"a": 1}}
            ],
            "stop_reason": "tool_use",
            "usage": {"input_tokens": 12, "output_tokens": 5}
        });
        let response = decode_response(&config(), &value)?;
        assert_eq!(response.provider_id, "anthropic");
        assert_eq!(response.model_id, "claude-test-1");
        assert_eq!(response.finish_reason, FinishReason::ToolCalls);
        assert_eq!(
            response.usage,
            Some(UsageMetrics {
                input_tokens: 12,
                output_tokens: 5
            })
        );
        assert_eq!(
            response
                .content
                .into_unvalidated_for_audit("test assertion"),
            "using a tool"
        );
        assert_eq!(response.tool_calls.len(), 1);
        Ok(())
    }

    #[test]
    fn decode_stop_reasons() -> Result<()> {
        for (raw, expected) in [
            ("end_turn", FinishReason::Stop),
            ("stop_sequence", FinishReason::Stop),
            ("max_tokens", FinishReason::Length),
            ("refusal", FinishReason::ContentFiltered),
            ("pause_turn", FinishReason::Other),
        ] {
            let value = json!({
                "content": [{"type": "text", "text": "x"}],
                "stop_reason": raw
            });
            let response = decode_response(&config(), &value)?;
            assert_eq!(response.finish_reason, expected, "{raw}");
            assert_eq!(response.model_id, "claude-test", "config model fallback");
            assert_eq!(response.usage, None);
        }
        Ok(())
    }

    #[test]
    fn decode_rejects_empty_and_malformed() {
        for value in [
            json!({}),
            json!({"content": []}),
            json!({"content": [{"type": "thinking", "thinking": "only"}], "stop_reason": "end_turn"}),
            json!({"content": [{"type": "text", "text": ""}], "stop_reason": "refusal"}),
            json!({"content": [{"type": "tool_use", "id": "", "name": "calc", "input": {}}]}),
            json!({"content": [{"type": "tool_use", "id": "t1", "name": "Calc!", "input": {}}]}),
        ] {
            let err = decode_response(&config(), &value);
            assert!(err.is_err(), "{value}");
            if let Err(err) = err {
                assert_eq!(err.kind(), ErrorKind::UpstreamFailure);
            }
        }
    }
}
