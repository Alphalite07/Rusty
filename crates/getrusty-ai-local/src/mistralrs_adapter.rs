//! In-process local inference via mistral.rs (feature `mistralrs`).
//!
//! [`MistralRsProvider`] adapts an already-loaded
//! [`mistralrs::Model`] to the [`AiProvider`] trait. Loading the model
//! — choosing files, device, and quantisation — is the caller's job;
//! verify artifact files with
//! [`crate::model_store::VerifiedModelStore`] before handing their
//! paths to a mistral.rs builder.
//!
//! # Request field handling
//!
//! No [`CompletionRequest`] field is silently ignored:
//!
//! - `messages`: text parts are concatenated per message (no
//!   separator is inserted). Image/audio parts are rejected with
//!   [`ErrorKind::CapabilityUnavailable`] — this adapter is text-only
//!   even if the underlying model is multimodal. `Role::Tool`
//!   messages must carry a `tool_call_id`, and non-tool messages must
//!   not, or the request is rejected with
//!   [`ErrorKind::InvalidInput`].
//! - `tools`: forwarded as mistral.rs function tools with
//!   `ToolChoice::Auto`. Emitted tool calls are returned untrusted.
//! - `structured_output`: forwarded as a mistral.rs JSON-schema
//!   generation constraint. The schema name and
//!   `require_native_grammar` flag are routing metadata consumed by
//!   the router; the schema itself is enforced by the engine.
//! - `max_tokens`: forwarded as the sampler's maximum generation
//!   length.
//! - `temperature`: forwarded to the sampler. When a temperature is
//!   given, sampling starts from mistral.rs' neutral parameters so
//!   the temperature actually takes effect (the builder's
//!   deterministic default pins `top_k = 1`, which would silently
//!   nullify any temperature). When no temperature is given,
//!   generation is deterministic (greedy), matching the mistral.rs
//!   builder default; this differs from typical cloud APIs.
//! - `preferred_capabilities`: routing metadata for
//!   `getrusty_ai::CapabilityRouter`, correctly ignored by providers.
//!
//! # Response handling
//!
//! The first choice is used (exactly one is requested). An empty
//! `choices` list, or a choice with neither content nor tool calls,
//! is an [`ErrorKind::UpstreamFailure`], never an empty success. The
//! finish reason is mapped from the engine's reported string
//! (`stop`, `length`, `tool_calls`, content-filter variants; anything
//! else becomes [`FinishReason::Other`]). Token usage is converted
//! with checked casts. The reported `model_id` is the configured
//! model name, not the engine's internal identifier, which may embed
//! a local filesystem path.
//!
//! # Feature cost
//!
//! Enabling `mistralrs` pulls a large inference-engine dependency
//! tree (candle, tokenizers, image/audio stacks, …) and substantially
//! increases build time and binary size. It is off by default and no
//! GPU backend features (`cuda`, `metal`, …) are enabled by this
//! crate; downstream crates that need them must enable them on the
//! `mistralrs` dependency deliberately.

use std::collections::HashMap;
use std::sync::Arc;

use getrusty_ai::caps;
use getrusty_ai::types::validate_id;
use getrusty_ai::{
    AiProvider, BoxFuture, CompletionRequest, CompletionResponse, ContentPart, FinishReason, Role,
    ToolCall, UsageMetrics,
};
use getrusty_core::{
    CapabilityDescriptor, CapabilityId, CapabilitySet, ErrorKind, Result, RustyError,
    untrusted_ai_output,
};

use crate::hardware::HardwareProfile;

// Not used directly: this dependency exists only to enable the
// `fancy-regex` feature on the `tokenizers` instance mistralrs-core
// depends on (see Cargo.toml). The `as _` import records that intent.
use tokenizers as _;
use toktrie_hf_tokenizers as _;

/// [`AiProvider`] backed by an in-process mistral.rs model.
///
/// The provider is text-only: it advertises `ai.text.completion`,
/// `ai.execution.local`, tool calling, and JSON-schema structured
/// output, plus the host hardware capabilities from
/// [`HardwareProfile::advertise_capabilities`]. Streaming and
/// vision/audio modalities are advertised as unavailable rather than
/// silently dropped.
pub struct MistralRsProvider {
    model: Arc<mistralrs::Model>,
    id: String,
    model_name: String,
    hardware: HardwareProfile,
}

impl core::fmt::Debug for MistralRsProvider {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MistralRsProvider")
            .field("id", &self.id)
            .field("model_name", &self.model_name)
            .field("hardware", &self.hardware)
            .field("model", &"<mistralrs::Model>")
            .finish()
    }
}

impl MistralRsProvider {
    /// Creates a provider over an already-loaded mistral.rs model,
    /// probing the host hardware for capability advertisement.
    ///
    /// `id` is the stable routing/audit identifier; `model_name` is
    /// the caller-chosen model label reported in responses (use a
    /// label, not a filesystem path).
    ///
    /// # Errors
    /// Returns [`ErrorKind::InvalidInput`] if `id` or `model_name` is
    /// empty, longer than 128 bytes, or contains control characters.
    pub fn new(
        model: Arc<mistralrs::Model>,
        id: impl Into<String>,
        model_name: impl Into<String>,
    ) -> Result<Self> {
        Self::with_hardware(model, id, model_name, HardwareProfile::detect())
    }

    /// Like [`MistralRsProvider::new`], with an explicit hardware
    /// profile instead of probing the host (for tests, or hosts with
    /// better information than the built-in heuristics).
    ///
    /// # Errors
    /// Returns [`ErrorKind::InvalidInput`] if `id` or `model_name` is
    /// empty, longer than 128 bytes, or contains control characters.
    pub fn with_hardware(
        model: Arc<mistralrs::Model>,
        id: impl Into<String>,
        model_name: impl Into<String>,
        hardware: HardwareProfile,
    ) -> Result<Self> {
        let id = id.into();
        let model_name = model_name.into();
        validate_provider_labels(&id, &model_name)?;
        Ok(Self {
            model,
            id,
            model_name,
            hardware,
        })
    }

    /// Caller-chosen model label reported as `model_id` in responses.
    #[must_use]
    pub fn model_name(&self) -> &str {
        &self.model_name
    }

    /// Hardware profile whose capabilities this provider advertises.
    #[must_use]
    pub fn hardware(&self) -> &HardwareProfile {
        &self.hardware
    }
}

/// Validates the provider id and model label: both must be
/// non-empty, at most 128 bytes, and free of control characters.
/// Extracted so the exact constructor contract is unit-testable
/// without a loaded model.
fn validate_provider_labels(id: &str, model_name: &str) -> Result<()> {
    validate_id("provider id", id)?;
    validate_id("model name", model_name)
}

/// Inserts a descriptor for a canonical capability constant. The
/// constants are covered by a unit test asserting each parses, so a
/// parse failure here would be a programming error; it is skipped
/// rather than panicking in a capability query.
fn insert_capability(
    set: &mut CapabilitySet,
    id: &str,
    descriptor: impl FnOnce(CapabilityId) -> CapabilityDescriptor,
) {
    if let Ok(parsed) = CapabilityId::parse(id) {
        set.insert(descriptor(parsed));
    }
}

impl AiProvider for MistralRsProvider {
    fn id(&self) -> &str {
        &self.id
    }

    fn capabilities(&self) -> CapabilitySet {
        let mut set = self.hardware.advertise_capabilities();
        insert_capability(
            &mut set,
            caps::TEXT_COMPLETION,
            CapabilityDescriptor::available,
        );
        insert_capability(
            &mut set,
            caps::EXECUTION_LOCAL,
            CapabilityDescriptor::available,
        );
        insert_capability(
            &mut set,
            caps::TOOL_CALLING,
            CapabilityDescriptor::available,
        );
        insert_capability(&mut set, caps::JSON_SCHEMA, CapabilityDescriptor::available);
        // The JSON-schema constraint is delegated to mistral.rs'
        // constrained decoding; whether a given model/engine build
        // enforces it with native grammar masking is not independently
        // verified by this adapter, hence degraded rather than
        // available.
        insert_capability(&mut set, caps::GRAMMAR_CONSTRAINED, |id| {
            CapabilityDescriptor::degraded(
                id,
                "JSON-schema constraint delegated to mistralrs; \
                 native grammar masking not independently verified",
            )
        });
        insert_capability(&mut set, caps::STREAMING, |id| {
            CapabilityDescriptor::unavailable(id, "streaming is not exposed by this adapter")
        });
        insert_capability(&mut set, caps::MODALITY_VISION, |id| {
            CapabilityDescriptor::unavailable(id, "text-only adapter")
        });
        insert_capability(&mut set, caps::MODALITY_AUDIO, |id| {
            CapabilityDescriptor::unavailable(id, "text-only adapter")
        });
        set
    }

    fn complete<'a>(
        &'a self,
        request: &'a CompletionRequest,
    ) -> BoxFuture<'a, Result<CompletionResponse>> {
        Box::pin(async move {
            // Validate first, before any inference work, so direct
            // callers (bypassing the router) get the same contract.
            request.validate()?;
            let builder = build_request(request)?;
            let response = self
                .model
                .send_chat_request(builder)
                .await
                .map_err(map_mistralrs_error)?;
            convert_response(response, &self.id, &self.model_name)
        })
    }
}

/// Maps a mistral.rs SDK error onto the Rusty error model. The
/// message is a fixed category label — engine error text may embed
/// prompts or local paths, so it is attached as the error *source*
/// for deliberate inspection instead of being copied into the message
/// that routing audit trails record.
fn map_mistralrs_error(err: mistralrs::error::Error) -> RustyError {
    let (kind, message) = match &err {
        mistralrs::error::Error::RequestValidation(_) => (
            ErrorKind::InvalidInput,
            "mistralrs rejected the request as invalid",
        ),
        mistralrs::error::Error::ModelLoad(_) => {
            (ErrorKind::UpstreamFailure, "mistralrs model loading failed")
        }
        mistralrs::error::Error::Inference(_) | mistralrs::error::Error::ModelError { .. } => {
            (ErrorKind::UpstreamFailure, "mistralrs inference failed")
        }
        mistralrs::error::Error::Channel(_) => (
            ErrorKind::UpstreamFailure,
            "mistralrs engine channel closed",
        ),
        mistralrs::error::Error::Management(_) => (
            ErrorKind::UpstreamFailure,
            "mistralrs model management failed",
        ),
        mistralrs::error::Error::Json(_) => {
            (ErrorKind::UpstreamFailure, "mistralrs JSON handling failed")
        }
        mistralrs::error::Error::UnexpectedResponse { .. } => (
            ErrorKind::UpstreamFailure,
            "mistralrs returned an unexpected response type",
        ),
        // The SDK error enum is #[non_exhaustive].
        _ => (ErrorKind::UpstreamFailure, "mistralrs request failed"),
    };
    RustyError::new(kind, message).with_source(err)
}

/// Converts a validated [`CompletionRequest`] into a mistral.rs
/// [`mistralrs::RequestBuilder`], honouring every generation field.
/// See the [module documentation](self) for the field-by-field
/// contract.
fn build_request(request: &CompletionRequest) -> Result<mistralrs::RequestBuilder> {
    let mut builder = mistralrs::RequestBuilder::new();

    for (index, message) in request.messages.iter().enumerate() {
        let text = message_text(index, message)?;
        // A tool_call_id on a non-tool message would be silently
        // dropped by add_message; reject instead of ignoring it.
        if message.role != Role::Tool && message.tool_call_id.is_some() {
            return Err(RustyError::new(
                ErrorKind::InvalidInput,
                format!("message {index} has a tool_call_id but is not a tool message"),
            ));
        }
        builder = match message.role {
            Role::System => builder.add_message(mistralrs::TextMessageRole::System, text),
            Role::User => builder.add_message(mistralrs::TextMessageRole::User, text),
            Role::Assistant => builder.add_message(mistralrs::TextMessageRole::Assistant, text),
            Role::Tool => {
                let Some(tool_call_id) = &message.tool_call_id else {
                    return Err(RustyError::new(
                        ErrorKind::InvalidInput,
                        format!("tool message {index} lacks a tool_call_id"),
                    ));
                };
                builder.add_tool_message(text, tool_call_id.clone())
            }
            // Role is #[non_exhaustive].
            _ => {
                return Err(RustyError::new(
                    ErrorKind::InvalidInput,
                    format!("message {index} has an unsupported role"),
                ));
            }
        };
    }

    if !request.tools.is_empty() {
        let tools = request
            .tools
            .iter()
            .map(|tool| {
                // validate() guarantees input_schema is a JSON object;
                // mistral.rs wants its entries as a map.
                let parameters: HashMap<String, serde_json::Value> =
                    tool.input_schema.as_object().map_or_default(|object| {
                        object
                            .iter()
                            .map(|(key, value)| (key.clone(), value.clone()))
                            .collect()
                    });
                mistralrs::Tool {
                    tp: mistralrs::ToolType::Function,
                    function: mistralrs::Function {
                        description: Some(tool.description.clone()),
                        name: tool.name.clone(),
                        parameters: Some(parameters),
                    },
                }
            })
            .collect();
        builder = builder
            .set_tools(tools)
            .set_tool_choice(mistralrs::ToolChoice::Auto);
    }

    if let Some(spec) = &request.structured_output {
        builder =
            builder.set_constraint(mistralrs::Constraint::JsonSchema(spec.json_schema.clone()));
    }

    // Sampling: explicit parameters in all cases. With a temperature,
    // start from neutral parameters — the builder default is
    // deterministic (top_k = 1), which would silently nullify the
    // requested temperature. Without one, deterministic generation
    // is the documented default.
    let mut sampling = if request.temperature.is_some() {
        mistralrs::SamplingParams::neutral()
    } else {
        mistralrs::SamplingParams::deterministic()
    };
    sampling.temperature = request.temperature.map(f64::from);
    sampling.max_len = request
        .max_tokens
        .map(|max_tokens| {
            usize::try_from(max_tokens).map_err(|_| {
                RustyError::new(ErrorKind::InvalidInput, "max_tokens does not fit in usize")
            })
        })
        .transpose()?;
    sampling.n_choices = 1;
    builder = builder.set_sampling(sampling);

    Ok(builder)
}

/// Concatenates a message's text parts (no separator inserted).
/// Non-text parts are rejected: this adapter is text-only.
fn message_text(index: usize, message: &getrusty_ai::Message) -> Result<String> {
    let mut text = String::new();
    for part in &message.parts {
        match part {
            ContentPart::Text { text: part_text } => text.push_str(part_text),
            ContentPart::Image { .. } => {
                return Err(RustyError::new(
                    ErrorKind::CapabilityUnavailable,
                    format!(
                        "message {index} contains an image part; \
                         this provider is text-only"
                    ),
                ));
            }
            ContentPart::Audio { .. } => {
                return Err(RustyError::new(
                    ErrorKind::CapabilityUnavailable,
                    format!(
                        "message {index} contains an audio part; \
                         this provider is text-only"
                    ),
                ));
            }
            // ContentPart is #[non_exhaustive].
            _ => {
                return Err(RustyError::new(
                    ErrorKind::CapabilityUnavailable,
                    format!(
                        "message {index} contains a non-text part; \
                         this provider is text-only"
                    ),
                ));
            }
        }
    }
    Ok(text)
}

/// Maps the engine's finish-reason string onto [`FinishReason`].
/// mistral.rs reports `stop`, `length`, `tool_calls`, `canceled`, and
/// generated-media variants; unrecognised values (including
/// `canceled`, which has no Rusty equivalent) become
/// [`FinishReason::Other`].
fn map_finish_reason(raw: &str) -> FinishReason {
    match raw {
        "stop" => FinishReason::Stop,
        "length" => FinishReason::Length,
        "tool_calls" => FinishReason::ToolCalls,
        "content_filter" | "content_filtered" => FinishReason::ContentFiltered,
        _ => FinishReason::Other,
    }
}

/// Converts a mistral.rs chat response into a [`CompletionResponse`]
/// with taint-wrapped content and tool calls.
///
/// # Errors
/// [`ErrorKind::UpstreamFailure`] on empty `choices`, a choice with
/// neither content nor tool calls, or token counts that do not fit
/// in `u64`.
fn convert_response(
    response: mistralrs::ChatCompletionResponse,
    provider_id: &str,
    model_name: &str,
) -> Result<CompletionResponse> {
    let origin = format!("{provider_id}:{model_name}");
    let usage = UsageMetrics {
        input_tokens: u64::try_from(response.usage.prompt_tokens).map_err(|_| {
            RustyError::new(
                ErrorKind::UpstreamFailure,
                "mistralrs reported prompt token count out of range",
            )
        })?,
        output_tokens: u64::try_from(response.usage.completion_tokens).map_err(|_| {
            RustyError::new(
                ErrorKind::UpstreamFailure,
                "mistralrs reported completion token count out of range",
            )
        })?,
    };

    let mut choices = response.choices.into_iter();
    let choice = choices.next().ok_or_else(|| {
        RustyError::new(ErrorKind::UpstreamFailure, "mistralrs returned no choices")
    })?;
    // Exactly one choice was requested; any extras are ignored and
    // the first is authoritative (documented in the module docs).

    let tool_calls: Vec<_> = choice
        .message
        .tool_calls
        .unwrap_or_default()
        .into_iter()
        .map(|call| {
            untrusted_ai_output(
                origin.clone(),
                ToolCall {
                    call_id: call.id,
                    name: call.function.name,
                    arguments_json: call.function.arguments,
                },
            )
        })
        .collect();

    let content = match choice.message.content {
        Some(content) => content,
        None if !tool_calls.is_empty() => String::new(),
        None => {
            return Err(RustyError::new(
                ErrorKind::UpstreamFailure,
                "mistralrs returned a choice with no content and no tool calls",
            ));
        }
    };

    Ok(CompletionResponse {
        provider_id: provider_id.to_string(),
        // The configured label, not the engine's identifier, which
        // may embed a local filesystem path.
        model_id: model_name.to_string(),
        content: untrusted_ai_output(origin, content),
        tool_calls,
        usage: Some(usage),
        finish_reason: map_finish_reason(&choice.finish_reason),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use getrusty_ai::{MediaSource, Message, StructuredOutputSpec, ToolDefinition};
    use getrusty_core::CapabilityStatus;
    use mistralrs::RequestLike;

    fn text_request() -> CompletionRequest {
        CompletionRequest::new(vec![
            Message::text(Role::System, "be terse"),
            Message::text(Role::User, "hello"),
        ])
    }

    #[test]
    fn canonical_capability_ids_parse() -> Result<()> {
        for id in [
            caps::TEXT_COMPLETION,
            caps::STREAMING,
            caps::GRAMMAR_CONSTRAINED,
            caps::JSON_SCHEMA,
            caps::TOOL_CALLING,
            caps::MODALITY_VISION,
            caps::MODALITY_AUDIO,
            caps::EXECUTION_LOCAL,
            caps::EXECUTION_CLOUD,
        ] {
            CapabilityId::parse(id)?;
        }
        Ok(())
    }

    #[test]
    fn build_request_maps_messages_and_deterministic_default() -> Result<()> {
        let mut builder = build_request(&text_request())?;
        assert_eq!(builder.messages_ref().len(), 2);
        let sampling = builder.take_sampling_params();
        assert_eq!(sampling.temperature, None);
        assert_eq!(sampling.top_k, Some(1));
        assert_eq!(sampling.max_len, None);
        assert_eq!(sampling.n_choices, 1);
        assert!(builder.take_tools().is_none());
        assert!(matches!(
            builder.take_constraint(),
            mistralrs::Constraint::None
        ));
        Ok(())
    }

    #[test]
    fn build_request_honours_temperature_and_max_tokens() -> Result<()> {
        let mut request = text_request();
        request.temperature = Some(0.7);
        request.max_tokens = Some(64);
        let mut builder = build_request(&request)?;
        let sampling = builder.take_sampling_params();
        // Temperature must not be nullified by a top_k = 1 pin.
        assert_eq!(sampling.temperature, Some(f64::from(0.7_f32)));
        assert_eq!(sampling.top_k, None);
        assert_eq!(sampling.max_len, Some(64));
        Ok(())
    }

    #[test]
    fn build_request_honours_tools_and_structured_output() -> Result<()> {
        let mut request = text_request();
        request.tools = vec![ToolDefinition {
            name: "calc".to_string(),
            description: "calculator".to_string(),
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {"x": {"type": "number"}}
            }),
        }];
        request.structured_output = Some(StructuredOutputSpec {
            schema_name: "answer".to_string(),
            json_schema: serde_json::json!({"type": "object"}),
            require_native_grammar: false,
        });
        request.validate()?;
        let mut builder = build_request(&request)?;
        let (tools, choice) = builder
            .take_tools()
            .ok_or_else(|| RustyError::new(ErrorKind::Internal, "tools missing"))?;
        assert_eq!(tools.len(), 1);
        assert_eq!(
            tools.first().map(|t| t.function.name.as_str()),
            Some("calc")
        );
        assert!(matches!(choice, mistralrs::ToolChoice::Auto));
        assert!(matches!(
            builder.take_constraint(),
            mistralrs::Constraint::JsonSchema(_)
        ));
        Ok(())
    }

    #[test]
    fn build_request_rejects_non_text_parts() {
        let request = CompletionRequest::new(vec![Message {
            role: Role::User,
            parts: vec![ContentPart::Image {
                media_type: "image/png".to_string(),
                source: MediaSource::Base64("aGVsbG8=".to_string()),
            }],
            tool_call_id: None,
            tool_calls: Vec::new(),
        }]);
        let err = build_request(&request).err().map(|err| err.kind());
        assert_eq!(err, Some(ErrorKind::CapabilityUnavailable));
    }

    #[test]
    fn build_request_enforces_tool_call_id_rules() -> Result<()> {
        // Tool message without an id.
        let request = CompletionRequest::new(vec![Message::text(Role::Tool, "result")]);
        assert_eq!(
            build_request(&request).err().map(|e| e.kind()),
            Some(ErrorKind::InvalidInput)
        );
        // User message with an id (would otherwise be dropped).
        let mut message = Message::text(Role::User, "hi");
        message.tool_call_id = Some("call-1".to_string());
        let request = CompletionRequest::new(vec![message]);
        assert_eq!(
            build_request(&request).err().map(|e| e.kind()),
            Some(ErrorKind::InvalidInput)
        );
        // Well-formed tool message.
        let mut message = Message::text(Role::Tool, "42");
        message.tool_call_id = Some("call-1".to_string());
        let request = CompletionRequest::new(vec![message]);
        let builder = build_request(&request)?;
        assert_eq!(builder.messages_ref().len(), 1);
        Ok(())
    }

    fn chat_response(
        choices: Vec<mistralrs::Choice>,
        prompt_tokens: usize,
        completion_tokens: usize,
    ) -> mistralrs::ChatCompletionResponse {
        mistralrs::ChatCompletionResponse {
            id: "chatcmpl-test".to_string(),
            choices,
            created: 0,
            model: "/home/someone/models/secret-path".to_string(),
            system_fingerprint: "local".to_string(),
            object: "chat.completion".to_string(),
            usage: mistralrs::Usage {
                completion_tokens,
                prompt_tokens,
                total_tokens: prompt_tokens + completion_tokens,
                avg_tok_per_sec: 0.0,
                avg_prompt_tok_per_sec: 0.0,
                avg_compl_tok_per_sec: 0.0,
                total_time_sec: 0.0,
                total_prompt_time_sec: 0.0,
                total_completion_time_sec: 0.0,
            },
        }
    }

    fn choice(
        content: Option<&str>,
        finish_reason: &str,
        tool_calls: Option<Vec<mistralrs::ToolCallResponse>>,
    ) -> mistralrs::Choice {
        mistralrs::Choice {
            finish_reason: finish_reason.to_string(),
            index: 0,
            message: mistralrs::ResponseMessage {
                content: content.map(str::to_string),
                role: "assistant".to_string(),
                tool_calls,
                reasoning_content: None,
            },
            logprobs: None,
        }
    }

    #[test]
    fn convert_response_success() -> Result<()> {
        let response = chat_response(vec![choice(Some("hi there"), "stop", None)], 10, 3);
        let converted = convert_response(response, "local-mistral", "mistral-7b")?;
        assert_eq!(converted.provider_id, "local-mistral");
        // Configured label, not the engine path-like identifier.
        assert_eq!(converted.model_id, "mistral-7b");
        assert_eq!(converted.finish_reason, FinishReason::Stop);
        assert_eq!(
            converted.usage,
            Some(UsageMetrics {
                input_tokens: 10,
                output_tokens: 3
            })
        );
        assert_eq!(converted.tool_calls.len(), 0);
        let content = converted
            .content
            .into_unvalidated_for_audit("unit test assertion");
        assert_eq!(content, "hi there");
        Ok(())
    }

    #[test]
    fn convert_response_empty_choices_is_upstream_failure() {
        let response = chat_response(vec![], 10, 0);
        assert_eq!(
            convert_response(response, "p", "m").err().map(|e| e.kind()),
            Some(ErrorKind::UpstreamFailure)
        );
    }

    #[test]
    fn convert_response_no_content_no_tools_is_upstream_failure() {
        let response = chat_response(vec![choice(None, "stop", None)], 10, 0);
        assert_eq!(
            convert_response(response, "p", "m").err().map(|e| e.kind()),
            Some(ErrorKind::UpstreamFailure)
        );
    }

    #[test]
    fn convert_response_tool_calls_and_finish_reasons() -> Result<()> {
        let calls = vec![mistralrs::ToolCallResponse {
            index: 0,
            id: "call-1".to_string(),
            tp: mistralrs::ToolCallType::Function,
            function: mistralrs::CalledFunction {
                name: "calc".to_string(),
                arguments: "{\"x\":1}".to_string(),
            },
        }];
        let response = chat_response(vec![choice(None, "tool_calls", Some(calls))], 5, 2);
        let converted = convert_response(response, "p", "m")?;
        assert_eq!(converted.finish_reason, FinishReason::ToolCalls);
        assert_eq!(converted.tool_calls.len(), 1);
        let first = converted
            .tool_calls
            .into_iter()
            .next()
            .ok_or_else(|| RustyError::new(ErrorKind::Internal, "tool call missing"))?
            .into_unvalidated_for_audit("unit test assertion");
        assert_eq!(first.call_id, "call-1");
        assert_eq!(first.name, "calc");
        assert_eq!(first.arguments_json, "{\"x\":1}");

        assert_eq!(map_finish_reason("length"), FinishReason::Length);
        assert_eq!(
            map_finish_reason("content_filter"),
            FinishReason::ContentFiltered
        );
        assert_eq!(map_finish_reason("canceled"), FinishReason::Other);
        assert_eq!(map_finish_reason("something-new"), FinishReason::Other);
        Ok(())
    }

    #[test]
    fn provider_id_and_model_name_are_validated() {
        // The exact validation the constructors run (constructing a
        // provider in a unit test would require a loaded model).
        for bad in ["", &"x".repeat(129), "bad\nid"] {
            assert!(validate_provider_labels(bad, "model").is_err(), "{bad:?}");
            assert!(
                validate_provider_labels("provider", bad).is_err(),
                "{bad:?}"
            );
        }
        assert!(validate_provider_labels("local-mistral", "mistral-7b").is_ok());
    }

    #[test]
    fn capability_advertisement_shape() -> Result<()> {
        // Exercise the same insertion logic the provider uses,
        // without needing a loaded model.
        let hardware = HardwareProfile {
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            logical_cpus: 4,
            simd_features: vec!["avx2".to_string()],
            accelerators: vec![],
        };
        let mut set = hardware.advertise_capabilities();
        insert_capability(
            &mut set,
            caps::TEXT_COMPLETION,
            CapabilityDescriptor::available,
        );
        insert_capability(
            &mut set,
            caps::EXECUTION_LOCAL,
            CapabilityDescriptor::available,
        );
        insert_capability(&mut set, caps::STREAMING, |id| {
            CapabilityDescriptor::unavailable(id, "streaming is not exposed by this adapter")
        });
        let text = set.get(&CapabilityId::parse(caps::TEXT_COMPLETION)?);
        assert!(matches!(
            text.map(|d| &d.status),
            Some(CapabilityStatus::Available)
        ));
        let streaming = set.get(&CapabilityId::parse(caps::STREAMING)?);
        assert!(matches!(
            streaming.map(|d| &d.status),
            Some(CapabilityStatus::Unavailable { .. })
        ));
        Ok(())
    }
}
