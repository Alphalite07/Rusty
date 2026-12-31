//! # `getrusty-ai-cloud`
//!
//! Hardened HTTP adapters implementing [`getrusty_ai::AiProvider`]
//! for OpenAI-compatible endpoints ([`OpenAiCompatProvider`],
//! covering hosted gateways and local servers such as Ollama) and
//! the Anthropic Messages API ([`AnthropicProvider`]).
//!
//! Security posture, enforced in [`http_guard`] and shared by
//! both providers:
//!
//! - Base URLs must be canonical HTTPS, or exact-loopback HTTP
//!   with an explicit opt-in (OpenAI-compatible only; Anthropic
//!   is HTTPS-only). Userinfo, query strings, fragments,
//!   whitespace/control characters, non-canonical IP forms
//!   (`127.1`, `0x7f.1`, octal), and invalid ports are rejected,
//!   so credentials can only ever travel in the dedicated API-key
//!   header to the exact host that was configured.
//! - Redirects and proxies are disabled in the HTTP client, so an
//!   authenticated request cannot be bounced to another origin or
//!   intercepted by an environment proxy.
//! - Response bodies are read under a hard streaming cap
//!   ([`http_guard::MAX_RESPONSE_BYTES`]); error bodies contribute
//!   only a sanitised, length-capped, API-key-scrubbed snippet to
//!   error messages.
//! - API keys are [`getrusty_core::SecretString`]s, validated to be
//!   header-safe, and never appear in `Debug` output, errors, or
//!   logs. Model text and tool calls are returned wrapped in
//!   [`getrusty_core::Untrusted`] with provider/model provenance.
//! - Capabilities are advertised honestly per config and endpoint
//!   locality, and unsupported request features (audio, grammar
//!   constraints, Anthropic structured output, disabled vision or
//!   tools) fail locally with
//!   [`getrusty_core::ErrorKind::CapabilityUnavailable`] instead of
//!   being silently dropped. Error retryability is classified so
//!   the router never leaks a bad or unauthorised request to
//!   fallback providers.
//!
//! Every `complete` call validates the request with
//! [`getrusty_ai::CompletionRequest::validate`] before any network
//! I/O, even when called directly rather than through the router.
//!
//! # Example
//!
//! ```no_run
//! use getrusty_ai_cloud::{OpenAiCompatConfig, OpenAiCompatProvider};
//! use getrusty_core::SecretString;
//!
//! fn main() -> getrusty_core::Result<()> {
//!     let provider = OpenAiCompatProvider::new(OpenAiCompatConfig::cloud(
//!         "openai",
//!         "https://api.openai.com/v1",
//!         "gpt-4o-mini",
//!         SecretString::new("sk-example"),
//!     ))?;
//!     assert_eq!(getrusty_ai::AiProvider::id(&provider), "openai");
//!     Ok(())
//! }
//! ```

#![forbid(unsafe_code)]

pub mod anthropic;
pub mod http_guard;
pub mod openai_compat;

pub use anthropic::{AnthropicConfig, AnthropicProvider};
pub use openai_compat::{OpenAiCompatConfig, OpenAiCompatProvider};

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::task::{Context, Poll};

    use getrusty_ai::{AiProvider, CompletionRequest, ContentPart, MediaSource, Message, Role};
    use getrusty_core::{ErrorKind, Result, SecretString};

    use super::{AnthropicConfig, AnthropicProvider, OpenAiCompatConfig, OpenAiCompatProvider};

    /// Polls a future that must complete without I/O. The error
    /// paths under test all fail before any socket is touched, so
    /// a single poll is enough; `Pending` is a test failure.
    fn block_on_ready<F: Future>(future: F) -> Option<F::Output> {
        let waker = std::task::Waker::noop();
        let mut context = Context::from_waker(waker);
        let mut future = Box::pin(future);
        match future.as_mut().poll(&mut context) {
            Poll::Ready(output) => Some(output),
            Poll::Pending => None,
        }
    }

    #[test]
    fn complete_validates_before_network() -> Result<()> {
        let provider = OpenAiCompatProvider::new(OpenAiCompatConfig::cloud(
            "openai",
            "https://api.openai.com/v1",
            "gpt-test",
            SecretString::new("sk-test"),
        ))?;
        // Empty request: validate() must reject it locally.
        let empty = CompletionRequest::new(vec![]);
        let outcome = block_on_ready(provider.complete(&empty));
        assert!(outcome.is_some(), "must fail without network I/O");
        if let Some(Err(err)) = outcome {
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
        }

        // Audio: capability error locally, never sent.
        let audio = CompletionRequest::new(vec![Message {
            role: Role::User,
            parts: vec![ContentPart::Audio {
                media_type: "audio/wav".to_string(),
                source: MediaSource::Base64("aGVsbG8=".to_string()),
            }],
            tool_call_id: None,
            tool_calls: Vec::new(),
        }]);
        let outcome = block_on_ready(provider.complete(&audio));
        assert!(matches!(
            outcome,
            Some(Err(ref err)) if err.kind() == ErrorKind::CapabilityUnavailable
        ));
        Ok(())
    }

    #[test]
    fn anthropic_complete_validates_before_network() -> Result<()> {
        let provider = AnthropicProvider::new(AnthropicConfig::new(
            "claude-test",
            SecretString::new("sk-ant-test"),
        ))?;
        let mut hot = CompletionRequest::new(vec![Message::text(Role::User, "hi")]);
        hot.temperature = Some(2.0);
        let outcome = block_on_ready(provider.complete(&hot));
        assert!(matches!(
            outcome,
            Some(Err(ref err)) if err.kind() == ErrorKind::InvalidInput
        ));
        Ok(())
    }
}
