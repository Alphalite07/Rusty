//! # `getrusty-ai`
//!
//! Capability-negotiating, provider-agnostic AI infrastructure for
//! Rusty.
//!
//! Core guarantees:
//! - `#![forbid(unsafe_code)]`
//! - Zero lock-in to any single async runtime or model provider: the
//!   [`AiProvider`] trait is executor-agnostic and this crate depends
//!   on no HTTP client, tensor engine, or provider SDK. Concrete
//!   cloud and local adapters live in separate crates
//!   (`getrusty-ai-cloud` and `getrusty-ai-local`).
//! - Explicit capability discovery and deterministic graceful
//!   fallback across local and cloud backends, via
//!   [`CapabilityRouter`].
//! - All model text and tool-call payloads are wrapped in
//!   [`getrusty_core::Untrusted`]; structured outputs are promoted to
//!   [`getrusty_core::Validated`] only through explicit validation
//!   ([`extract_validated_json`]).
//! - Deterministic offline record/replay cassettes for CI regression
//!   testing, fingerprinted with SHA-256 over canonical request JSON.
//! - Optional WebAssembly component sandboxing (`sandboxed-tools`
//!   feature) for safe execution of LLM-invoked tools: allowlisted
//!   tools only, executed inside `getrusty-sandbox` quotas, outputs
//!   returned still tainted.
//!
//! Requests are validated before routing (see
//! [`CompletionRequest::validate`]); providers are trusted to report
//! their own identity honestly, and the router rejects responses
//! whose provider id does not match the provider that was called.

#![forbid(unsafe_code)]

pub mod cassette;
pub mod provider;
pub mod router;
#[cfg(feature = "sandboxed-tools")]
pub mod sandbox_bridge;
pub mod structured;
pub mod types;

pub use cassette::{Cassette, CassetteEntry, CassetteProvider, RecordingProvider};
pub use provider::{AiProvider, BoxFuture, CompletionStream, caps};
pub use router::{AttemptRecord, CapabilityRouter, RoutedCompletion, RoutedCompletionStream};
#[cfg(feature = "sandboxed-tools")]
pub use sandbox_bridge::SandboxedToolRegistry;
pub use structured::extract_validated_json;
pub use types::{
    CompletionRequest, CompletionResponse, CompletionStreamChunk, ContentPart, FinishReason,
    MediaSource, Message, Role, StructuredOutputSpec, ToolCall, ToolDefinition,
    ToolExecutionOutput, UsageMetrics,
};
