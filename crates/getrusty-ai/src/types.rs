//! Strongly typed, serializable AI request/response primitives
//! enforcing [`getrusty_core::Untrusted`] boundaries on model-generated
//! outputs.

use std::collections::BTreeSet;

use getrusty_core::{CapabilityId, ErrorKind, Result, RustyError, Untrusted};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Maximum length, in bytes, of a tool name.
pub const MAX_TOOL_NAME_BYTES: usize = 64;

/// Maximum length, in bytes, of identifiers such as tool-call ids and
/// structured-output schema names.
pub const MAX_ID_BYTES: usize = 128;

/// Validates a tool name against `[a-z0-9_-]{1,64}`.
///
/// Tool names cross trust boundaries in both directions (advertised
/// to models, echoed back in untrusted tool calls), so one shared
/// validator is used everywhere.
///
/// # Errors
/// Returns [`ErrorKind::InvalidInput`] if the name is empty, overlong,
/// or contains characters outside `[a-z0-9_-]`.
pub fn validate_tool_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > MAX_TOOL_NAME_BYTES
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err(RustyError::new(
            ErrorKind::InvalidInput,
            format!("invalid tool name '{name}' (must match [a-z0-9_-]{{1,64}})"),
        ));
    }
    Ok(())
}

/// Validates a short identifier: non-empty, bounded, and free of
/// control characters.
///
/// # Errors
/// Returns [`ErrorKind::InvalidInput`] describing the violation.
pub fn validate_id(label: &str, value: &str) -> Result<()> {
    if value.is_empty() || value.len() > MAX_ID_BYTES {
        return Err(RustyError::new(
            ErrorKind::InvalidInput,
            format!(
                "{label} must be 1..={MAX_ID_BYTES} bytes, got {}",
                value.len()
            ),
        ));
    }
    if value.chars().any(char::is_control) {
        return Err(RustyError::new(
            ErrorKind::InvalidInput,
            format!("{label} must not contain control characters"),
        ));
    }
    Ok(())
}

/// Conversational role in a multi-turn prompt sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Role {
    /// High-priority instruction message.
    System,
    /// End-user input.
    User,
    /// Model-generated assistant turn.
    Assistant,
    /// Output returned from an executed tool.
    Tool,
}

/// Reference to non-text multimodal input data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
#[non_exhaustive]
pub enum MediaSource {
    /// Remote URL or `data:` URI. [`CompletionRequest::validate`]
    /// requires the `https://` or `data:` scheme so a request cannot
    /// silently point a provider at plaintext or local-file URLs;
    /// providers that fetch URLs must still apply their own SSRF
    /// policy, as an `https://` URL can name an internal host.
    Url(String),
    /// Base64-encoded binary payload.
    Base64(String),
}

/// Individual multimodal segment inside a [`Message`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[non_exhaustive]
pub enum ContentPart {
    /// Plain UTF-8 text.
    Text {
        /// Text content.
        text: String,
    },
    /// Visual input requiring `ai.modality.vision`.
    Image {
        /// MIME type (for example `image/png`).
        media_type: String,
        /// Image reference or inline payload.
        source: MediaSource,
    },
    /// Audio input requiring `ai.modality.audio`.
    Audio {
        /// MIME type (for example `audio/wav`).
        media_type: String,
        /// Audio reference or inline payload.
        source: MediaSource,
    },
}

/// Single turn in a conversation history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    /// Speaker role.
    pub role: Role,
    /// Ordered multimodal parts. Must be non-empty; enforced by
    /// [`CompletionRequest::validate`].
    pub parts: Vec<ContentPart>,
    /// Correlation identifier when `role == Role::Tool`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    /// Tool calls emitted by an assistant turn. They must be followed
    /// by exactly one matching [`Role::Tool`] result per call before
    /// another non-tool message.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<ToolCall>,
}

impl Message {
    /// Convenience constructor for a plain text message.
    #[must_use]
    pub fn text(role: Role, text: impl Into<String>) -> Self {
        Self {
            role,
            parts: vec![ContentPart::Text { text: text.into() }],
            tool_call_id: None,
            tool_calls: Vec::new(),
        }
    }

    /// Creates an assistant turn containing tool calls and no text.
    #[must_use]
    pub fn assistant_tool_calls(tool_calls: Vec<ToolCall>) -> Self {
        Self {
            role: Role::Assistant,
            parts: Vec::new(),
            tool_call_id: None,
            tool_calls,
        }
    }
}

/// Declarative tool specification advertised to a model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolDefinition {
    /// Unique tool name (`[a-z0-9_-]{1,64}`).
    pub name: String,
    /// Natural-language description guiding model selection.
    pub description: String,
    /// JSON Schema describing accepted parameters. Must be a JSON
    /// object; enforced by [`CompletionRequest::validate`]. The
    /// schema itself is not compiled or validated beyond that.
    pub input_schema: Value,
}

/// Raw tool invocation emitted by an AI model. Always delivered
/// wrapped in [`Untrusted`]; the name must be allowlist-checked and
/// the arguments parsed and validated before any execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCall {
    /// Provider-assigned correlation identifier.
    pub call_id: String,
    /// Requested tool name.
    pub name: String,
    /// Raw JSON argument string emitted by the model.
    pub arguments_json: String,
}

/// Result produced after executing a tool call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolExecutionOutput {
    /// Original tool-call correlation identifier.
    pub call_id: String,
    /// Executed tool name.
    pub tool_name: String,
    /// Returned JSON payload.
    pub payload_json: String,
    /// Whether the payload represents a domain-level tool error.
    pub is_error: bool,
}

/// Structured output constraint attached to a [`CompletionRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuredOutputSpec {
    /// Logical schema name.
    pub schema_name: String,
    /// Target JSON Schema definition. Must be a JSON object.
    pub json_schema: Value,
    /// When `true`, the router refuses providers lacking native
    /// grammar-constrained decoding
    /// (`ai.output.grammar_constrained`). When `false`, it prefers
    /// grammar-constrained, then JSON-schema providers, and otherwise
    /// relies on validated text extraction.
    pub require_native_grammar: bool,
}

/// Provider-agnostic model completion request.
///
/// Construct freely, but note the router calls
/// [`CompletionRequest::validate`] before negotiating, so malformed
/// requests fail locally with [`ErrorKind::InvalidInput`] instead of
/// being leaked to every fallback provider.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompletionRequest {
    /// Ordered conversation messages. Must be non-empty.
    pub messages: Vec<Message>,
    /// Optional callable tool definitions.
    #[serde(default)]
    pub tools: Vec<ToolDefinition>,
    /// Optional structured JSON output contract.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structured_output: Option<StructuredOutputSpec>,
    /// Optional hard token cap. Must be greater than zero when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u32>,
    /// Optional sampling temperature. Must be finite and within
    /// `0.0..=2.0` when set (the range providers commonly accept;
    /// individual providers may narrow it further).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f32>,
    /// Caller preference weights (for example, prefer
    /// `ai.execution.local` over cloud). Each capability may appear
    /// at most once, with a non-zero weight.
    #[serde(default)]
    pub preferred_capabilities: Vec<(CapabilityId, u32)>,
}

impl CompletionRequest {
    /// Creates a minimal request containing the provided messages.
    #[must_use]
    pub const fn new(messages: Vec<Message>) -> Self {
        Self {
            messages,
            tools: Vec::new(),
            structured_output: None,
            max_tokens: None,
            temperature: None,
            preferred_capabilities: Vec::new(),
        }
    }

    /// Validates the request's structural invariants.
    ///
    /// This is deliberately semantic validation, not size policy:
    /// hosts that need request-size or message-count caps should
    /// enforce them before routing, as legitimate limits vary by
    /// deployment.
    ///
    /// # Errors
    /// Returns [`ErrorKind::InvalidInput`] describing the first
    /// violation found: empty messages or message parts, malformed
    /// tool-call ordering or payloads, malformed media sources,
    /// duplicate or malformed tool definitions, non-object schemas,
    /// out-of-range temperature, zero `max_tokens`, or
    /// duplicate/zero-weight preferred capabilities.
    pub fn validate(&self) -> Result<()> {
        let invalid = |message: String| Err(RustyError::new(ErrorKind::InvalidInput, message));

        if self.messages.is_empty() {
            return invalid("completion request must contain at least one message".to_string());
        }
        validate_message_sequence(&self.messages)?;

        let mut tool_names = BTreeSet::new();
        for tool in &self.tools {
            validate_tool_name(&tool.name)?;
            if !tool_names.insert(tool.name.as_str()) {
                return invalid(format!("duplicate tool definition '{}'", tool.name));
            }
            if tool.description.trim().is_empty() {
                return invalid(format!("tool '{}' must have a description", tool.name));
            }
            if !tool.input_schema.is_object() {
                return invalid(format!(
                    "tool '{}' input_schema must be a JSON object",
                    tool.name
                ));
            }
        }

        if let Some(spec) = &self.structured_output {
            validate_id("schema_name", &spec.schema_name)?;
            if !spec.json_schema.is_object() {
                return invalid("structured_output json_schema must be a JSON object".to_string());
            }
        }

        if self.max_tokens == Some(0) {
            return invalid("max_tokens must be greater than zero when set".to_string());
        }
        if let Some(temperature) = self.temperature
            && (!temperature.is_finite() || !(0.0..=2.0).contains(&temperature))
        {
            return invalid(format!(
                "temperature must be finite and within 0.0..=2.0, got {temperature}"
            ));
        }

        let mut preferred = BTreeSet::new();
        for (capability, weight) in &self.preferred_capabilities {
            if *weight == 0 {
                return invalid(format!(
                    "preferred capability '{capability}' must have a non-zero weight"
                ));
            }
            if !preferred.insert(capability.as_str()) {
                return invalid(format!("duplicate preferred capability '{capability}'"));
            }
        }

        Ok(())
    }
}

fn validate_message_sequence(messages: &[Message]) -> Result<()> {
    let invalid = |message: String| Err(RustyError::new(ErrorKind::InvalidInput, message));
    let mut pending_tool_calls = BTreeSet::new();
    let mut seen_tool_calls = BTreeSet::new();
    for (index, message) in messages.iter().enumerate() {
        if message.parts.is_empty()
            && (message.role != Role::Assistant || message.tool_calls.is_empty())
        {
            return invalid(format!("message {index} must contain at least one part"));
        }
        if let Some(call_id) = &message.tool_call_id {
            validate_id("tool_call_id", call_id)?;
        }
        for part in &message.parts {
            match part {
                ContentPart::Text { .. } => {}
                ContentPart::Image { media_type, source }
                | ContentPart::Audio { media_type, source } => {
                    validate_media_type(media_type)?;
                    validate_media_source(source)?;
                }
            }
        }
        if !pending_tool_calls.is_empty() && message.role != Role::Tool {
            return invalid(format!(
                "message {index} must return all pending tool-call results before another turn"
            ));
        }
        match message.role {
            Role::Assistant => {
                if message.tool_call_id.is_some() {
                    return invalid(format!(
                        "assistant message {index} must not have a tool_call_id"
                    ));
                }
                for call in &message.tool_calls {
                    validate_id("tool call id", &call.call_id)?;
                    validate_tool_name(&call.name)?;
                    let arguments: Value =
                        serde_json::from_str(&call.arguments_json).map_err(|error| {
                            RustyError::new(
                                ErrorKind::InvalidInput,
                                format!(
                                    "assistant tool call '{}' has invalid JSON arguments: {error}",
                                    call.call_id
                                ),
                            )
                        })?;
                    if !arguments.is_object() {
                        return invalid(format!(
                            "assistant tool call '{}' arguments must be a JSON object",
                            call.call_id
                        ));
                    }
                    if !seen_tool_calls.insert(call.call_id.as_str()) {
                        return invalid(format!(
                            "duplicate assistant tool call id '{}'",
                            call.call_id
                        ));
                    }
                    pending_tool_calls.insert(call.call_id.as_str());
                }
            }
            Role::Tool => {
                if !message.tool_calls.is_empty() {
                    return invalid(format!("tool message {index} must not emit tool calls"));
                }
                let Some(call_id) = message.tool_call_id.as_deref() else {
                    return invalid(format!("tool message {index} requires a tool_call_id"));
                };
                if !pending_tool_calls.remove(call_id) {
                    return invalid(format!(
                        "tool message {index} has no matching preceding assistant tool call"
                    ));
                }
            }
            Role::System | Role::User => {
                if message.tool_call_id.is_some() || !message.tool_calls.is_empty() {
                    return invalid(format!(
                        "non-assistant message {index} must not contain tool-call metadata"
                    ));
                }
            }
        }
    }
    if !pending_tool_calls.is_empty() {
        return invalid("assistant tool calls are missing their tool results".to_string());
    }
    Ok(())
}

fn validate_media_type(media_type: &str) -> Result<()> {
    let valid = !media_type.is_empty()
        && media_type.len() <= MAX_ID_BYTES
        && media_type.bytes().all(|b| b.is_ascii_graphic())
        && media_type.matches('/').count() == 1
        && !media_type.starts_with('/')
        && !media_type.ends_with('/');
    if valid {
        Ok(())
    } else {
        Err(RustyError::new(
            ErrorKind::InvalidInput,
            format!("malformed media type '{media_type}'"),
        ))
    }
}

fn validate_media_source(source: &MediaSource) -> Result<()> {
    match source {
        MediaSource::Url(url) => {
            if url.starts_with("https://") || url.starts_with("data:") {
                Ok(())
            } else {
                Err(RustyError::new(
                    ErrorKind::InvalidInput,
                    "media URL must use the https:// or data: scheme",
                ))
            }
        }
        MediaSource::Base64(payload) => {
            let valid = !payload.is_empty()
                && payload
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='));
            if valid {
                Ok(())
            } else {
                Err(RustyError::new(
                    ErrorKind::InvalidInput,
                    "base64 media payload is empty or contains invalid characters",
                ))
            }
        }
    }
}

/// Token consumption metrics reported by a provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageMetrics {
    /// Prompt tokens processed.
    pub input_tokens: u64,
    /// Completion tokens generated.
    pub output_tokens: u64,
}

impl UsageMetrics {
    /// Returns total tokens consumed, saturating on overflow.
    #[must_use]
    pub const fn total_tokens(self) -> u64 {
        self.input_tokens.saturating_add(self.output_tokens)
    }
}

/// Standardized reason generation terminated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum FinishReason {
    /// Natural end-of-turn stop token.
    Stop,
    /// Generation halted at the `max_tokens` limit.
    Length,
    /// Model paused to emit tool call(s).
    ToolCalls,
    /// Provider safety filter truncated output.
    ContentFiltered,
    /// Unknown or provider-specific stop reason.
    Other,
}

/// Model completion response with mandatory [`Untrusted`] taint
/// isolation on all model-generated text and tool-call payloads.
///
/// Deliberately not `Serialize`: serializing a response would require
/// unwrapping the taint boundary. Record/replay cassettes are the
/// explicit, documented exception for test artifacts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletionResponse {
    /// Provider identifier that fulfilled the request. The router
    /// verifies this matches the provider it called.
    pub provider_id: String,
    /// Exact model identifier executed.
    pub model_id: String,
    /// Untrusted generated text payload.
    pub content: Untrusted<String>,
    /// Untrusted tool invocations emitted by the model.
    pub tool_calls: Vec<Untrusted<ToolCall>>,
    /// Reported token usage, if available from the backend.
    pub usage: Option<UsageMetrics>,
    /// Termination reason.
    pub finish_reason: FinishReason,
}

/// One update yielded by a completion stream.
///
/// Text remains tainted exactly like buffered completion output.
/// Usage and finish metadata are optional because providers may
/// report them in a separate terminal event or not at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletionStreamChunk {
    /// Newly generated model text, if this update contains text.
    pub delta: Option<Untrusted<String>>,
    /// Cumulative or terminal usage metrics reported by the provider.
    pub usage: Option<UsageMetrics>,
    /// Set when the provider reports that generation has finished.
    pub finish_reason: Option<FinishReason>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_request() -> CompletionRequest {
        CompletionRequest::new(vec![Message::text(Role::User, "hello")])
    }

    #[test]
    fn valid_request_passes() -> Result<()> {
        valid_request().validate()
    }

    #[test]
    fn rejects_empty_messages_and_parts() {
        assert!(CompletionRequest::new(vec![]).validate().is_err());
        let req = CompletionRequest::new(vec![Message {
            role: Role::User,
            parts: vec![],
            tool_call_id: None,
            tool_calls: Vec::new(),
        }]);
        assert!(req.validate().is_err());
    }

    #[test]
    fn rejects_bad_temperature_and_max_tokens() {
        for temperature in [f32::NAN, f32::INFINITY, -0.1, 2.1] {
            let mut req = valid_request();
            req.temperature = Some(temperature);
            assert!(req.validate().is_err(), "temperature {temperature}");
        }
        let mut req = valid_request();
        req.temperature = Some(2.0);
        assert!(req.validate().is_ok());
        req.max_tokens = Some(0);
        assert!(req.validate().is_err());
    }

    #[test]
    fn rejects_duplicate_and_malformed_tools() {
        let tool = |name: &str| ToolDefinition {
            name: name.to_string(),
            description: "does a thing".to_string(),
            input_schema: serde_json::json!({"type": "object"}),
        };
        let mut req = valid_request();
        req.tools = vec![tool("calc"), tool("calc")];
        assert!(req.validate().is_err());

        let mut req = valid_request();
        req.tools = vec![tool("Calc!")];
        assert!(req.validate().is_err());

        let mut req = valid_request();
        let mut bad_schema = tool("calc");
        bad_schema.input_schema = serde_json::json!("not an object");
        req.tools = vec![bad_schema];
        assert!(req.validate().is_err());
    }

    #[test]
    fn rejects_insecure_media_and_bad_base64() {
        let image = |source: MediaSource| {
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
        assert!(
            image(MediaSource::Url("http://example.com/a.png".into()))
                .validate()
                .is_err()
        );
        assert!(
            image(MediaSource::Url("file:///etc/passwd".into()))
                .validate()
                .is_err()
        );
        assert!(
            image(MediaSource::Url("https://example.com/a.png".into()))
                .validate()
                .is_ok()
        );
        assert!(
            image(MediaSource::Base64("not base64!".into()))
                .validate()
                .is_err()
        );
        assert!(
            image(MediaSource::Base64("aGVsbG8=".into()))
                .validate()
                .is_ok()
        );
    }

    #[test]
    fn rejects_duplicate_or_zero_weight_preferences() -> Result<()> {
        let cap = CapabilityId::parse("ai.execution.local")?;
        let mut req = valid_request();
        req.preferred_capabilities = vec![(cap.clone(), 10), (cap.clone(), 20)];
        assert!(req.validate().is_err());

        let mut req = valid_request();
        req.preferred_capabilities = vec![(cap, 0)];
        assert!(req.validate().is_err());
        Ok(())
    }

    #[test]
    fn validates_assistant_tool_call_history_order() -> Result<()> {
        let call = ToolCall {
            call_id: "call_1".to_string(),
            name: "wordcount".to_string(),
            arguments_json: r#"{"text":"hello"}"#.to_string(),
        };
        let valid = CompletionRequest::new(vec![
            Message::text(Role::User, "count words"),
            Message::assistant_tool_calls(vec![call.clone()]),
            Message {
                role: Role::Tool,
                parts: vec![ContentPart::Text {
                    text: r#"{"words":1}"#.to_string(),
                }],
                tool_call_id: Some("call_1".to_string()),
                tool_calls: Vec::new(),
            },
            Message::text(Role::Assistant, "There is one word."),
        ]);
        valid.validate()?;

        let orphan = CompletionRequest::new(vec![Message {
            role: Role::Tool,
            parts: vec![ContentPart::Text {
                text: "{}".to_string(),
            }],
            tool_call_id: Some("call_1".to_string()),
            tool_calls: Vec::new(),
        }]);
        assert!(orphan.validate().is_err());

        let missing_result = CompletionRequest::new(vec![
            Message::assistant_tool_calls(vec![call.clone()]),
            Message::text(Role::User, "skip the tool"),
        ]);
        assert!(missing_result.validate().is_err());

        let wrong_result = CompletionRequest::new(vec![
            Message::assistant_tool_calls(vec![call]),
            Message {
                role: Role::Tool,
                parts: vec![ContentPart::Text {
                    text: "{}".to_string(),
                }],
                tool_call_id: Some("different_call".to_string()),
                tool_calls: Vec::new(),
            },
        ]);
        assert!(wrong_result.validate().is_err());
        Ok(())
    }

    #[test]
    fn rejects_invalid_assistant_tool_call_payloads() {
        for (call_id, name, arguments_json) in [
            ("", "wordcount", "{}"),
            ("call_1", "invalid name", "{}"),
            ("call_1", "wordcount", "{"),
            ("call_1", "wordcount", "[]"),
        ] {
            let request =
                CompletionRequest::new(vec![Message::assistant_tool_calls(vec![ToolCall {
                    call_id: call_id.to_string(),
                    name: name.to_string(),
                    arguments_json: arguments_json.to_string(),
                }])]);
            assert!(request.validate().is_err());
        }
    }
}
