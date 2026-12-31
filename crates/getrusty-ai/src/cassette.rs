//! Deterministic offline record/replay cassettes for reproducible AI
//! testing, agent evaluation, and zero-API-key CI suites.
//!
//! A cassette maps a SHA-256 fingerprint of the canonical request
//! JSON to a recorded response. Replay re-wraps recorded content in
//! [`getrusty_core::Untrusted`], so replayed model output goes through
//! exactly the same validation as live output.
//!
//! **Sensitivity warning:** cassettes contain raw model output (and,
//! via the request fingerprint, are keyed to exact prompts). Treat
//! cassette files as test artifacts that may contain sensitive
//! content: never record production traffic containing secrets or
//! personal data into a cassette you commit to version control.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use getrusty_core::{
    CapabilityDescriptor, CapabilityId, CapabilitySet, ErrorKind, Result, RustyError,
    ShutdownToken, taint::untrusted_ai_output,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::provider::{AiProvider, BoxFuture, CompletionStream, caps};
use crate::types::{
    CompletionRequest, CompletionResponse, CompletionStreamChunk, FinishReason, ToolCall,
    UsageMetrics,
};

/// Current cassette schema version.
pub const CASSETTE_SCHEMA_VERSION: u32 = 1;

/// Serializable snapshot of a single recorded AI interaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CassetteEntry {
    /// SHA-256 hex fingerprint of the canonical request JSON; see
    /// [`fingerprint_request`]. Must match the key under which the
    /// entry is stored in [`Cassette::entries`].
    pub request_hash: String,
    /// Provider identifier that originally produced the response.
    pub provider_id: String,
    /// Model identifier that originally produced the response.
    pub model_id: String,
    /// Raw text response body, re-wrapped into
    /// [`getrusty_core::Untrusted`] on replay.
    pub content: String,
    /// Recorded tool calls, re-wrapped into
    /// [`getrusty_core::Untrusted`] on replay.
    #[serde(default)]
    pub tool_calls: Vec<ToolCall>,
    /// Recorded usage metrics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<UsageMetrics>,
    /// Recorded finish reason.
    pub finish_reason: FinishReason,
}

/// Collection of deterministic recorded AI responses indexed by
/// request fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cassette {
    /// Format version for forward-compatible schema evolution.
    pub schema_version: u32,
    /// Entries keyed by canonical request fingerprint.
    pub entries: BTreeMap<String, CassetteEntry>,
}

impl Default for Cassette {
    fn default() -> Self {
        Self::new()
    }
}

impl Cassette {
    /// Creates an empty cassette at the current schema version.
    #[must_use]
    pub fn new() -> Self {
        Self {
            schema_version: CASSETTE_SCHEMA_VERSION,
            entries: BTreeMap::new(),
        }
    }

    /// Inserts or updates a recorded entry, keyed by the entry's own
    /// `request_hash` so key and entry can never disagree through
    /// this API.
    pub fn insert(&mut self, entry: CassetteEntry) {
        self.entries.insert(entry.request_hash.clone(), entry);
    }

    /// Validates cassette integrity: supported schema version, every
    /// entry stored under its own fingerprint, and fingerprints in
    /// canonical SHA-256 hex form.
    ///
    /// Deserialization alone does not guarantee these invariants (a
    /// hand-edited or corrupted cassette file could violate them), so
    /// [`Cassette::from_json`] and [`CassetteProvider::new`] both run
    /// this check. A mismatch is rejected rather than silently
    /// replaying a response recorded for a different request.
    ///
    /// # Errors
    /// Returns [`ErrorKind::InvalidInput`] describing the violation.
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != CASSETTE_SCHEMA_VERSION {
            return Err(RustyError::new(
                ErrorKind::InvalidInput,
                format!(
                    "unsupported cassette schema_version {} (expected {CASSETTE_SCHEMA_VERSION})",
                    self.schema_version
                ),
            ));
        }
        for (key, entry) in &self.entries {
            if key != &entry.request_hash {
                return Err(RustyError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "cassette entry stored under key '{key}' but declares request_hash '{}'",
                        entry.request_hash
                    ),
                ));
            }
            if !is_sha256_hex(key) {
                return Err(RustyError::new(
                    ErrorKind::InvalidInput,
                    format!("cassette key '{key}' is not a SHA-256 hex fingerprint"),
                ));
            }
            if entry.provider_id.is_empty() || entry.model_id.is_empty() {
                return Err(RustyError::new(
                    ErrorKind::InvalidInput,
                    "cassette entry provider_id and model_id must not be empty",
                ));
            }
        }
        Ok(())
    }

    /// Serializes the cassette to deterministic pretty JSON for
    /// version control. Entries are stored in a `BTreeMap`, so output
    /// ordering is stable across runs.
    ///
    /// # Errors
    /// Returns [`ErrorKind::Internal`] on serialization failure.
    pub fn to_json_pretty(&self) -> Result<String> {
        serde_json::to_string_pretty(self).map_err(|err| {
            RustyError::new(
                ErrorKind::Internal,
                format!("failed to serialize cassette: {err}"),
            )
            .with_source(err)
        })
    }

    /// Parses and validates a cassette from JSON.
    ///
    /// # Errors
    /// Returns [`ErrorKind::InvalidInput`] if the JSON is malformed,
    /// the schema version is unsupported, or entry integrity checks
    /// fail (see [`Cassette::validate`]).
    pub fn from_json(raw: &str) -> Result<Self> {
        let cassette: Self = serde_json::from_str(raw).map_err(|err| {
            RustyError::new(
                ErrorKind::InvalidInput,
                format!("failed to parse cassette JSON: {err}"),
            )
            .with_source(err)
        })?;
        cassette.validate()?;
        Ok(cassette)
    }
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Computes the stable SHA-256 hex fingerprint of `request` over its
/// canonical JSON serialization.
///
/// Canonicalisation rests on: struct field order (fixed by the type
/// definition), `serde_json` maps serializing in sorted key order
/// (the `preserve_order` feature is not enabled), and `f32`
/// temperature serializing deterministically. Changing the
/// `CompletionRequest` shape therefore changes fingerprints, which is
/// why cassettes carry a schema version.
///
/// SHA-256 (rather than a fast non-cryptographic hash) is deliberate:
/// cassette files are shared test artifacts, and a colliding
/// fingerprint would replay a response recorded for a different
/// request.
///
/// # Errors
/// Returns [`ErrorKind::InvalidInput`] if the request cannot be
/// serialized.
pub fn fingerprint_request(request: &CompletionRequest) -> Result<String> {
    let canonical = serde_json::to_string(request).map_err(|err| {
        RustyError::new(
            ErrorKind::InvalidInput,
            format!("cannot fingerprint non-serializable request: {err}"),
        )
        .with_source(err)
    })?;
    let digest = Sha256::digest(canonical.as_bytes());
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use core::fmt::Write as _;
        // Writing to a String is infallible; the result is ignored
        // deliberately rather than unwrapped.
        let _ = write!(hex, "{byte:02x}");
    }
    Ok(hex)
}

/// Offline [`AiProvider`] replaying deterministic responses from a
/// [`Cassette`].
#[derive(Debug, Clone)]
pub struct CassetteProvider {
    id: String,
    cassette: Arc<Cassette>,
    capabilities: CapabilitySet,
}

impl CassetteProvider {
    /// Creates a replay provider.
    ///
    /// By default it advertises only `ai.text.completion` and
    /// `ai.execution.local`: a cassette must not overclaim
    /// capabilities (grammar-constrained decoding, tool calling,
    /// vision) that the recorded traffic may never have exercised.
    /// Use [`CassetteProvider::with_capabilities`] to advertise
    /// exactly what a given cassette covers, for targeted routing
    /// tests.
    ///
    /// # Errors
    /// Returns [`ErrorKind::InvalidInput`] if the cassette fails
    /// integrity validation, or if static capability parsing fails.
    pub fn new(id: impl Into<String>, cassette: Cassette) -> Result<Self> {
        cassette.validate()?;
        let mut capabilities = CapabilitySet::new();
        for cap in [
            caps::TEXT_COMPLETION,
            caps::STREAMING,
            caps::EXECUTION_LOCAL,
        ] {
            capabilities.insert(CapabilityDescriptor::available(CapabilityId::parse(cap)?));
        }
        Ok(Self {
            id: id.into(),
            cassette: Arc::new(cassette),
            capabilities,
        })
    }

    /// Overrides the advertised [`CapabilitySet`]. The caller is
    /// responsible for the honesty of the claim: only advertise
    /// capabilities the cassette actually contains recordings for.
    #[must_use]
    pub fn with_capabilities(mut self, capabilities: CapabilitySet) -> Self {
        self.capabilities = capabilities;
        self
    }
}

impl AiProvider for CassetteProvider {
    fn id(&self) -> &str {
        &self.id
    }

    fn capabilities(&self) -> CapabilitySet {
        self.capabilities.clone()
    }

    fn complete<'a>(
        &'a self,
        request: &'a CompletionRequest,
    ) -> BoxFuture<'a, Result<CompletionResponse>> {
        Box::pin(async move {
            let hash = fingerprint_request(request)?;
            let entry = self.cassette.entries.get(&hash).ok_or_else(|| {
                RustyError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "cassette '{}' has no recorded response for request hash '{hash}'",
                        self.id
                    ),
                )
            })?;

            let origin = format!("cassette:{}:{}", self.id, entry.model_id);
            let tool_calls = entry
                .tool_calls
                .iter()
                .cloned()
                .map(|tc| untrusted_ai_output(&origin, tc))
                .collect();

            Ok(CompletionResponse {
                provider_id: self.id.clone(),
                model_id: entry.model_id.clone(),
                content: untrusted_ai_output(&origin, entry.content.clone()),
                tool_calls,
                usage: entry.usage,
                finish_reason: entry.finish_reason,
            })
        })
    }

    fn stream<'a>(
        &'a self,
        request: &'a CompletionRequest,
        shutdown: ShutdownToken,
    ) -> BoxFuture<'a, Result<Box<dyn CompletionStream>>> {
        Box::pin(async move {
            request.validate()?;
            if shutdown.is_cancelled() {
                return Err(RustyError::new(
                    ErrorKind::Cancelled,
                    "cassette streaming was cancelled before replay",
                ));
            }
            let hash = fingerprint_request(request)?;
            let entry = self.cassette.entries.get(&hash).ok_or_else(|| {
                RustyError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "cassette '{}' has no recorded response for request hash '{hash}'",
                        self.id
                    ),
                )
            })?;
            let origin = format!("cassette:{}:{}", self.id, entry.model_id);
            let delta = (!entry.content.is_empty())
                .then(|| untrusted_ai_output(&origin, entry.content.clone()));
            let completion = CompletionStreamChunk {
                delta: None,
                usage: entry.usage,
                finish_reason: Some(entry.finish_reason),
            };
            Ok(Box::new(CassetteReplayStream {
                delta,
                completion: Some(completion),
                shutdown,
            }) as Box<dyn CompletionStream>)
        })
    }
}

struct CassetteReplayStream {
    delta: Option<getrusty_core::Untrusted<String>>,
    completion: Option<CompletionStreamChunk>,
    shutdown: ShutdownToken,
}

impl CompletionStream for CassetteReplayStream {
    fn next(&mut self) -> BoxFuture<'_, Result<Option<CompletionStreamChunk>>> {
        Box::pin(async move {
            if self.shutdown.is_cancelled() {
                return Err(RustyError::new(
                    ErrorKind::Cancelled,
                    "cassette streaming was cancelled during replay",
                ));
            }
            if let Some(delta) = self.delta.take() {
                return Ok(Some(CompletionStreamChunk {
                    delta: Some(delta),
                    usage: None,
                    finish_reason: None,
                }));
            }
            Ok(self.completion.take())
        })
    }
}

/// Transparent decorator recording live [`AiProvider`] traffic into a
/// [`Cassette`] for later offline replay.
///
/// Recording necessarily unwraps the [`getrusty_core::Untrusted`]
/// boundary — a cassette stores raw model output by design. That is
/// the one deliberate, audited use of
/// `into_unvalidated_for_audit` in this crate, and it is why the
/// sensitivity warning at the top of this module exists: only record
/// traffic you are willing to store, and review cassettes before
/// committing them.
#[derive(Debug)]
pub struct RecordingProvider<P> {
    inner: P,
    cassette: Mutex<Cassette>,
}

impl<P: AiProvider> RecordingProvider<P> {
    /// Wraps `inner` with an empty recorder cassette.
    #[must_use]
    pub fn new(inner: P) -> Self {
        Self {
            inner,
            cassette: Mutex::new(Cassette::new()),
        }
    }

    /// Exports a cloned snapshot of all recorded interactions.
    #[must_use]
    pub fn snapshot(&self) -> Cassette {
        self.cassette
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl<P: AiProvider> AiProvider for RecordingProvider<P> {
    fn id(&self) -> &str {
        self.inner.id()
    }

    fn capabilities(&self) -> CapabilitySet {
        self.inner.capabilities()
    }

    fn complete<'a>(
        &'a self,
        request: &'a CompletionRequest,
    ) -> BoxFuture<'a, Result<CompletionResponse>> {
        Box::pin(async move {
            let hash = fingerprint_request(request)?;
            let response = self.inner.complete(request).await?;

            // Recording explicitly clones the raw payload solely for
            // offline test replay. See the type-level warning.
            let raw_content = response
                .content
                .clone()
                .into_unvalidated_for_audit("cassette test recorder snapshot");
            let raw_tools = response
                .tool_calls
                .iter()
                .cloned()
                .map(|tc| tc.into_unvalidated_for_audit("cassette test recorder tool snapshot"))
                .collect();

            let entry = CassetteEntry {
                request_hash: hash,
                provider_id: response.provider_id.clone(),
                model_id: response.model_id.clone(),
                content: raw_content,
                tool_calls: raw_tools,
                usage: response.usage,
                finish_reason: response.finish_reason,
            };

            self.cassette
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(entry);

            Ok(response)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Message, Role};
    use core::future::Future;
    use core::pin::Pin;
    use core::task::{Context, Poll, Waker};

    fn poll_once<F: Future>(fut: F) -> Option<F::Output> {
        let mut fut = Box::pin(fut);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        match Pin::as_mut(&mut fut).poll(&mut cx) {
            Poll::Ready(v) => Some(v),
            Poll::Pending => None,
        }
    }

    fn recorded_cassette() -> Result<(CompletionRequest, Cassette)> {
        let req = CompletionRequest::new(vec![Message::text(Role::User, "2+2?")]);
        let hash = fingerprint_request(&req)?;
        let mut cassette = Cassette::new();
        cassette.insert(CassetteEntry {
            request_hash: hash,
            provider_id: "recorded-cloud".to_string(),
            model_id: "test-llm".to_string(),
            content: "4".to_string(),
            tool_calls: Vec::new(),
            usage: Some(UsageMetrics {
                input_tokens: 4,
                output_tokens: 1,
            }),
            finish_reason: FinishReason::Stop,
        });
        Ok((req, cassette))
    }

    #[test]
    fn cassette_roundtrips_json_and_replays_deterministically() -> Result<()> {
        let (req, cassette) = recorded_cassette()?;
        let json = cassette.to_json_pretty()?;
        let reloaded = Cassette::from_json(&json)?;
        let provider = CassetteProvider::new("ci-replay", reloaded)?;

        let resp = poll_once(provider.complete(&req)).ok_or_else(|| {
            RustyError::new(
                ErrorKind::Internal,
                "cassette replay must resolve immediately",
            )
        })??;

        let validated = resp.content.validate_with(|s| {
            s.parse::<u32>()
                .map_err(|e| format!("expected integer: {e}"))
        })?;
        assert_eq!(*validated.get(), 4);
        Ok(())
    }

    #[test]
    fn cassette_miss_returns_actionable_error() -> Result<()> {
        let provider = CassetteProvider::new("empty-replay", Cassette::new())?;
        let req = CompletionRequest::new(vec![Message::text(Role::User, "unrecorded")]);
        let res = poll_once(provider.complete(&req))
            .ok_or_else(|| RustyError::new(ErrorKind::Internal, "expected ready future"))?;
        assert!(res.is_err());
        if let Err(err) = res {
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(err.message().contains("empty-replay"));
        }
        Ok(())
    }

    #[test]
    fn cassette_stream_replays_tainted_delta_and_finish_metadata() -> Result<()> {
        let (req, cassette) = recorded_cassette()?;
        let provider = CassetteProvider::new("stream-replay", cassette)?;
        let controller = getrusty_core::ShutdownController::new();
        let mut stream = poll_once(provider.stream(&req, controller.token()))
            .ok_or_else(|| RustyError::new(ErrorKind::Internal, "expected ready stream"))??;

        let delta = poll_once(stream.next())
            .ok_or_else(|| RustyError::new(ErrorKind::Internal, "expected ready delta"))??
            .ok_or_else(|| RustyError::new(ErrorKind::Internal, "expected recorded delta"))?;
        let text = delta
            .delta
            .ok_or_else(|| RustyError::new(ErrorKind::Internal, "expected tainted text"))?
            .validate_with(Ok::<String, String>)?;
        assert_eq!(text.get(), "4");
        assert_eq!(delta.usage, None);

        let finish = poll_once(stream.next())
            .ok_or_else(|| RustyError::new(ErrorKind::Internal, "expected ready metadata"))??
            .ok_or_else(|| RustyError::new(ErrorKind::Internal, "expected finish metadata"))?;
        assert_eq!(finish.finish_reason, Some(FinishReason::Stop));
        assert_eq!(
            finish.usage,
            Some(UsageMetrics {
                input_tokens: 4,
                output_tokens: 1
            })
        );
        assert!(poll_once(stream.next()).is_some_and(|item| matches!(item, Ok(None))));
        Ok(())
    }

    #[test]
    fn cassette_stream_observes_shutdown_cancellation() -> Result<()> {
        let (req, cassette) = recorded_cassette()?;
        let provider = CassetteProvider::new("cancelled-replay", cassette)?;
        let controller = getrusty_core::ShutdownController::new();
        let mut stream = poll_once(provider.stream(&req, controller.token()))
            .ok_or_else(|| RustyError::new(ErrorKind::Internal, "expected ready stream"))??;
        controller.trigger();

        let result = poll_once(stream.next())
            .ok_or_else(|| RustyError::new(ErrorKind::Internal, "expected ready cancellation"))?;
        assert_eq!(
            result.err().map(|error| error.kind()),
            Some(ErrorKind::Cancelled)
        );
        Ok(())
    }

    #[test]
    fn tampered_cassette_key_mismatch_is_rejected() -> Result<()> {
        let (_req, cassette) = recorded_cassette()?;
        let json = cassette.to_json_pretty()?;
        // Re-key the entry under a different (well-formed) hash, as a
        // hand-edited or corrupted cassette file might.
        let hash = fingerprint_request(&CompletionRequest::new(vec![Message::text(
            Role::User,
            "2+2?",
        )]))?;
        let other = "0".repeat(64);
        let tampered = json.replacen(&format!("\"{hash}\": {{"), &format!("\"{other}\": {{"), 1);
        assert_ne!(tampered, json);
        assert!(Cassette::from_json(&tampered).is_err());

        let bad_version = json.replace(
            &format!("\"schema_version\": {CASSETTE_SCHEMA_VERSION}"),
            "\"schema_version\": 99",
        );
        assert!(Cassette::from_json(&bad_version).is_err());
        Ok(())
    }

    #[test]
    fn fingerprint_is_sha256_and_request_sensitive() -> Result<()> {
        let a = CompletionRequest::new(vec![Message::text(Role::User, "hello")]);
        let b = CompletionRequest::new(vec![Message::text(Role::User, "hello!")]);
        let hash_a = fingerprint_request(&a)?;
        assert_eq!(hash_a.len(), 64);
        assert!(is_sha256_hex(&hash_a));
        assert_eq!(hash_a, fingerprint_request(&a)?);
        assert_ne!(hash_a, fingerprint_request(&b)?);
        Ok(())
    }
}
