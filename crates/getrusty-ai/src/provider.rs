//! Runtime-agnostic AI provider trait and canonical capability
//! identifiers.

use core::future::Future;
use core::pin::Pin;

use getrusty_core::{CapabilitySet, ErrorKind, Result, RustyError, ShutdownToken};

use crate::types::{CompletionRequest, CompletionResponse, CompletionStreamChunk};

/// Canonical namespaced capability IDs shared across all Rusty AI
/// backends.
///
/// Providers advertise these (or their own namespaced extensions) in
/// their [`CapabilitySet`]; the router derives requirements from the
/// same constants, so the strings must never drift.
pub mod caps {
    /// Core text generation support.
    pub const TEXT_COMPLETION: &str = "ai.text.completion";
    /// Runtime-agnostic streaming completion updates.
    pub const STREAMING: &str = "ai.inference.streaming";
    /// Native grammar/token-mask constrained decoding.
    pub const GRAMMAR_CONSTRAINED: &str = "ai.output.grammar_constrained";
    /// Provider-enforced JSON Schema response mode.
    pub const JSON_SCHEMA: &str = "ai.output.json_schema";
    /// Native function/tool-calling support.
    pub const TOOL_CALLING: &str = "ai.tools.calling";
    /// Image understanding support.
    pub const MODALITY_VISION: &str = "ai.modality.vision";
    /// Audio understanding support.
    pub const MODALITY_AUDIO: &str = "ai.modality.audio";
    /// In-process / on-device execution (zero external network
    /// egress).
    pub const EXECUTION_LOCAL: &str = "ai.execution.local";
    /// Remote cloud API execution.
    pub const EXECUTION_CLOUD: &str = "ai.execution.cloud";
}

/// Object-safe boxed future preserving executor independence.
///
/// Providers return this instead of `async fn` so the trait stays
/// object-safe and no async runtime is forced on consumers. The
/// allocation per call is deliberate: provider calls are network- or
/// model-bound, never hot-loop work.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Executor-independent stream of completion updates.
///
/// Implementations must honor the supplied shutdown token between
/// reads and return generated text only inside [`getrusty_core::Untrusted`].
pub trait CompletionStream: Send {
    /// Resolves to the next update, or `None` after a clean finish.
    ///
    /// # Errors
    /// Returns provider, transport, decoding, or cancellation errors.
    fn next(&mut self) -> BoxFuture<'_, Result<Option<CompletionStreamChunk>>>;
}

/// Unified contract implemented by local engines, cloud HTTP
/// adapters, and offline cassette replay providers.
///
/// Implementations must:
/// - return a stable, unique [`AiProvider::id`] (the router rejects
///   duplicate registrations and responses claiming a different id);
/// - advertise capabilities honestly, including degraded and
///   unavailable features, because routing decisions trust them;
/// - wrap all model-generated text and tool calls in
///   [`getrusty_core::Untrusted`] with accurate provenance;
/// - classify failures with accurate
///   [`getrusty_core::Retryability`], because the router's fallback
///   behaviour depends on it: non-retryable errors stop routing
///   immediately so invalid or unauthorized requests are not leaked
///   to secondary providers;
/// - never include secrets, prompts, or credentials in error
///   messages, which may be recorded in routing audit trails.
pub trait AiProvider: Send + Sync {
    /// Unique stable identifier for routing, auditing, and taint
    /// provenance.
    fn id(&self) -> &str;

    /// Declares the provider's live capability set, including
    /// degraded and unavailable features.
    fn capabilities(&self) -> CapabilitySet;

    /// Executes a completion request.
    ///
    /// The request has already been validated by the router when
    /// called through [`crate::CapabilityRouter`]; direct callers
    /// should call [`CompletionRequest::validate`] themselves.
    fn complete<'a>(
        &'a self,
        request: &'a CompletionRequest,
    ) -> BoxFuture<'a, Result<CompletionResponse>>;

    /// Starts a streaming completion, when supported.
    ///
    /// The default implementation reports that streaming is
    /// unavailable. Implementations must check cancellation before
    /// starting network or model work and while waiting for updates.
    ///
    /// # Errors
    /// Returns [`ErrorKind::CapabilityUnavailable`] by default, or
    /// a provider-specific request or cancellation error.
    fn stream<'a>(
        &'a self,
        _request: &'a CompletionRequest,
        _shutdown: ShutdownToken,
    ) -> BoxFuture<'a, Result<Box<dyn CompletionStream>>> {
        Box::pin(async {
            Err(RustyError::new(
                ErrorKind::CapabilityUnavailable,
                "streaming completions are not supported by this provider",
            ))
        })
    }
}
