//! Hybrid local/cloud capability-negotiating AI router with auditable
//! fallback.

use core::fmt;
use std::sync::Arc;

use getrusty_core::{
    CapabilityId, CapabilityNegotiator, ErrorKind, Requirement, Result, Retryability, RustyError,
    ShutdownToken,
};

use crate::provider::{AiProvider, BoxFuture, CompletionStream, caps};
use crate::types::{CompletionRequest, CompletionResponse, CompletionStreamChunk, ContentPart};

/// Maximum length, in bytes, of a provider error summary recorded in
/// an [`AttemptRecord`]. Summaries are truncated so a verbose or
/// hostile provider cannot flood audit logs.
const MAX_ERROR_SUMMARY_BYTES: usize = 256;

/// Audit record of one provider attempt during routing execution.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AttemptRecord {
    /// Provider identifier attempted.
    pub provider_id: String,
    /// Whether this attempt succeeded.
    pub succeeded: bool,
    /// Semantic category of the failure, when the attempt failed.
    pub error_kind: Option<ErrorKind>,
    /// Bounded failure summary when the attempt returned an error.
    /// Providers are contractually required not to put secrets or
    /// prompt content in error messages; the summary is additionally
    /// truncated before recording.
    pub error_summary: Option<String>,
}

/// Successful completion paired with full capability negotiation and
/// fallback telemetry.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RoutedCompletion {
    /// Model response. Outputs remain [`getrusty_core::Untrusted`].
    pub response: CompletionResponse,
    /// Winning provider identifier.
    pub selected_provider: String,
    /// Explicit degradation warnings for the winning candidate.
    pub degradation_notes: Vec<String>,
    /// Chronological record of all provider attempts, including
    /// failed primaries.
    pub attempts: Vec<AttemptRecord>,
}

/// A selected provider stream with routing metadata.
pub struct RoutedCompletionStream {
    stream: Box<dyn CompletionStream>,
    /// Winning provider identifier.
    pub selected_provider: String,
    /// Explicit degradation warnings for the winning candidate.
    pub degradation_notes: Vec<String>,
    /// Attempts made while opening the stream.
    pub attempts: Vec<AttemptRecord>,
}

impl fmt::Debug for RoutedCompletionStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoutedCompletionStream")
            .field("selected_provider", &self.selected_provider)
            .field("degradation_notes", &self.degradation_notes)
            .field("attempts", &self.attempts)
            .finish_non_exhaustive()
    }
}

impl RoutedCompletionStream {
    /// Reads the next provider update.
    ///
    /// # Errors
    /// Returns transport, decoding, or cancellation errors from the
    /// selected provider after opening the stream.
    pub fn next_update(&mut self) -> BoxFuture<'_, Result<Option<CompletionStreamChunk>>> {
        self.stream.next()
    }
}

/// Capability-aware router orchestrating heterogeneous local and
/// cloud [`AiProvider`]s.
#[derive(Default)]
pub struct CapabilityRouter {
    providers: Vec<Arc<dyn AiProvider>>,
}

impl fmt::Debug for CapabilityRouter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ids: Vec<&str> = self.providers.iter().map(|p| p.id()).collect();
        f.debug_struct("CapabilityRouter")
            .field("providers", &ids)
            .finish_non_exhaustive()
    }
}

impl CapabilityRouter {
    /// Creates an empty router. Routing with zero providers fails
    /// with [`ErrorKind::CapabilityUnavailable`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a provider candidate. Registration order breaks
    /// equal-score ties.
    ///
    /// # Errors
    /// Returns [`ErrorKind::InvalidInput`] if the provider id is
    /// empty or already registered. Duplicate ids are rejected
    /// because audit records and taint provenance are keyed by id;
    /// silently shadowing a provider would corrupt both.
    pub fn register(&mut self, provider: Arc<dyn AiProvider>) -> Result<&mut Self> {
        let id = provider.id();
        if id.is_empty() {
            return Err(RustyError::new(
                ErrorKind::InvalidInput,
                "provider id must not be empty",
            ));
        }
        if self.providers.iter().any(|p| p.id() == id) {
            return Err(RustyError::new(
                ErrorKind::InvalidInput,
                format!("duplicate provider id '{id}'"),
            ));
        }
        self.providers.push(provider);
        Ok(self)
    }

    /// Returns the registered provider ids in registration order.
    #[must_use]
    pub fn provider_ids(&self) -> Vec<&str> {
        self.providers.iter().map(|p| p.id()).collect()
    }

    /// Derives capability requirements directly from the semantic
    /// contents of `request`.
    ///
    /// Hard requirements: text completion always; vision/audio when
    /// the messages contain those parts; tool calling (degraded
    /// allowed) when tools are advertised; native grammar-constrained
    /// decoding when the structured-output spec demands it. Grammar
    /// and JSON-schema support are otherwise preferred, as are the
    /// caller's explicit preferred capabilities.
    ///
    /// # Errors
    /// Returns [`ErrorKind::InvalidInput`] if the request fails
    /// [`CompletionRequest::validate`].
    pub fn derive_requirements(request: &CompletionRequest) -> Result<Vec<Requirement>> {
        request.validate()?;

        let mut reqs = vec![Requirement::Required {
            id: CapabilityId::parse(caps::TEXT_COMPLETION)?,
            allow_degraded: false,
        }];

        let mut needs_vision = false;
        let mut needs_audio = false;
        for msg in &request.messages {
            for part in &msg.parts {
                match part {
                    ContentPart::Text { .. } => {}
                    ContentPart::Image { .. } => needs_vision = true,
                    ContentPart::Audio { .. } => needs_audio = true,
                }
            }
        }

        if needs_vision {
            reqs.push(Requirement::Required {
                id: CapabilityId::parse(caps::MODALITY_VISION)?,
                allow_degraded: false,
            });
        }
        if needs_audio {
            reqs.push(Requirement::Required {
                id: CapabilityId::parse(caps::MODALITY_AUDIO)?,
                allow_degraded: false,
            });
        }
        if !request.tools.is_empty() {
            reqs.push(Requirement::Required {
                id: CapabilityId::parse(caps::TOOL_CALLING)?,
                allow_degraded: true,
            });
        }

        if let Some(spec) = &request.structured_output {
            let grammar_id = CapabilityId::parse(caps::GRAMMAR_CONSTRAINED)?;
            let schema_id = CapabilityId::parse(caps::JSON_SCHEMA)?;
            if spec.require_native_grammar {
                reqs.push(Requirement::Required {
                    id: grammar_id,
                    allow_degraded: false,
                });
            } else {
                reqs.push(Requirement::Preferred {
                    id: grammar_id,
                    weight: 200,
                });
                reqs.push(Requirement::Preferred {
                    id: schema_id,
                    weight: 100,
                });
            }
        }

        for (cap_id, weight) in &request.preferred_capabilities {
            reqs.push(Requirement::Preferred {
                id: cap_id.clone(),
                weight: *weight,
            });
        }

        Ok(reqs)
    }

    /// Negotiates capabilities across registered providers and
    /// executes with deterministic fallback across ranked candidates.
    ///
    /// Fallback happens only on retryable or fallback-recommended
    /// failures. A non-retryable error stops routing immediately and
    /// is returned as-is, so invalid or unauthorized requests are not
    /// leaked to secondary providers. A response whose
    /// `provider_id` does not match the provider that was called is
    /// treated as a non-retryable upstream failure: audit and taint
    /// provenance must never be forgeable by a buggy adapter.
    ///
    /// # Errors
    /// - [`ErrorKind::InvalidInput`] if the request is malformed.
    /// - [`ErrorKind::CapabilityUnavailable`] if zero providers
    ///   satisfy the derived requirements.
    /// - The exact non-retryable provider error, when one occurs.
    /// - [`ErrorKind::UpstreamFailure`] if every qualifying candidate
    ///   fails retryably; the message summarises each attempt.
    pub async fn complete(&self, request: &CompletionRequest) -> Result<RoutedCompletion> {
        let requirements = Self::derive_requirements(request)?;

        let candidates: Vec<(String, getrusty_core::CapabilitySet, Arc<dyn AiProvider>)> = self
            .providers
            .iter()
            .map(|p| (p.id().to_string(), p.capabilities(), Arc::clone(p)))
            .collect();

        let plan = CapabilityNegotiator::plan(candidates, &requirements)?;
        let mut attempts = Vec::with_capacity(plan.ranked_candidates.len());

        for candidate in plan.ranked_candidates {
            let provider_id = candidate.provider_name;
            match candidate.provider.complete(request).await {
                Ok(response) if response.provider_id == provider_id => {
                    attempts.push(AttemptRecord {
                        provider_id: provider_id.clone(),
                        succeeded: true,
                        error_kind: None,
                        error_summary: None,
                    });
                    return Ok(RoutedCompletion {
                        response,
                        selected_provider: provider_id,
                        degradation_notes: candidate.degradation_notes,
                        attempts,
                    });
                }
                Ok(response) => {
                    let err = RustyError::new(
                        ErrorKind::UpstreamFailure,
                        format!(
                            "provider '{provider_id}' returned a response claiming provider_id '{}'",
                            response.provider_id
                        ),
                    )
                    .with_retryability(Retryability::NonRetryable);
                    attempts.push(failed_attempt(&provider_id, &err));
                    return Err(err);
                }
                Err(err) => {
                    let retryability = err.retryability();

                    #[cfg(feature = "tracing")]
                    tracing::warn!(
                        provider = %provider_id,
                        retryability = ?retryability,
                        error_kind = ?err.kind(),
                        "ai provider attempt failed"
                    );

                    attempts.push(failed_attempt(&provider_id, &err));

                    if retryability == Retryability::NonRetryable {
                        return Err(err);
                    }
                }
            }
        }

        let summary = attempts
            .iter()
            .map(|a| {
                format!(
                    "{}: {}",
                    a.provider_id,
                    a.error_summary.as_deref().unwrap_or("unknown failure")
                )
            })
            .collect::<Vec<_>>()
            .join(" | ");

        Err(RustyError::new(
            ErrorKind::UpstreamFailure,
            format!("all qualifying AI providers failed: {summary}"),
        ))
    }

    /// Negotiates a provider that advertises streaming and opens its
    /// stream. Fallback applies only while opening; after the first
    /// stream is returned, its errors are surfaced directly because
    /// restarting could duplicate already-delivered output.
    ///
    /// # Errors
    /// Returns [`ErrorKind::InvalidInput`] for malformed requests,
    /// [`ErrorKind::CapabilityUnavailable`] when no provider supports
    /// streaming, or a provider error if no candidate can open a
    /// stream.
    pub async fn stream(
        &self,
        request: &CompletionRequest,
        shutdown: ShutdownToken,
    ) -> Result<RoutedCompletionStream> {
        if !request.tools.is_empty() {
            return Err(RustyError::new(
                ErrorKind::CapabilityUnavailable,
                "router streaming currently supports text deltas, not tool-call deltas",
            ));
        }
        let mut requirements = Self::derive_requirements(request)?;
        requirements.push(Requirement::Required {
            id: CapabilityId::parse(caps::STREAMING)?,
            allow_degraded: false,
        });
        let candidates: Vec<(String, getrusty_core::CapabilitySet, Arc<dyn AiProvider>)> = self
            .providers
            .iter()
            .map(|provider| {
                (
                    provider.id().to_string(),
                    provider.capabilities(),
                    Arc::clone(provider),
                )
            })
            .collect();
        let plan = CapabilityNegotiator::plan(candidates, &requirements)?;
        let mut attempts = Vec::with_capacity(plan.ranked_candidates.len());
        for candidate in plan.ranked_candidates {
            let provider_id = candidate.provider_name;
            match candidate.provider.stream(request, shutdown.clone()).await {
                Ok(stream) => {
                    attempts.push(AttemptRecord {
                        provider_id: provider_id.clone(),
                        succeeded: true,
                        error_kind: None,
                        error_summary: None,
                    });
                    return Ok(RoutedCompletionStream {
                        stream,
                        selected_provider: provider_id,
                        degradation_notes: candidate.degradation_notes,
                        attempts,
                    });
                }
                Err(error) => {
                    attempts.push(failed_attempt(&provider_id, &error));
                    if error.retryability() == Retryability::NonRetryable {
                        return Err(error);
                    }
                }
            }
        }
        let summary = attempts
            .iter()
            .map(|attempt| {
                format!(
                    "{}: {}",
                    attempt.provider_id,
                    attempt
                        .error_summary
                        .as_deref()
                        .unwrap_or("unknown failure")
                )
            })
            .collect::<Vec<_>>()
            .join(" | ");
        Err(RustyError::new(
            ErrorKind::UpstreamFailure,
            format!("all qualifying streaming AI providers failed: {summary}"),
        ))
    }
}

fn failed_attempt(provider_id: &str, err: &RustyError) -> AttemptRecord {
    AttemptRecord {
        provider_id: provider_id.to_string(),
        succeeded: false,
        error_kind: Some(err.kind()),
        error_summary: Some(truncate_summary(&err.to_string())),
    }
}

fn truncate_summary(summary: &str) -> String {
    if summary.len() <= MAX_ERROR_SUMMARY_BYTES {
        return summary.to_string();
    }
    let mut end = MAX_ERROR_SUMMARY_BYTES;
    while !summary.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...[truncated]", &summary[..end])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cassette::{Cassette, CassetteEntry, CassetteProvider, fingerprint_request};
    use crate::types::{FinishReason, MediaSource, Message, Role};
    use core::future::Future;
    use core::pin::Pin;
    use core::task::{Context, Poll, Waker};
    use getrusty_core::{CapabilityDescriptor, CapabilitySet, taint::untrusted_ai_output};
    use std::task::Wake;

    struct ThreadWake(std::thread::Thread);
    impl Wake for ThreadWake {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }

    fn block_on<F: Future>(fut: F) -> F::Output {
        let mut fut = Box::pin(fut);
        let waker = Waker::from(Arc::new(ThreadWake(std::thread::current())));
        let mut cx = Context::from_waker(&waker);
        loop {
            match Pin::as_mut(&mut fut).poll(&mut cx) {
                Poll::Ready(out) => return out,
                Poll::Pending => std::thread::park(),
            }
        }
    }

    struct StubProvider {
        id: String,
        caps: CapabilitySet,
        fail_with: Option<ErrorKind>,
        reply: String,
        claimed_id: Option<String>,
    }

    impl StubProvider {
        fn new(id: &str, cap_ids: &[&str]) -> Result<Self> {
            let mut caps = CapabilitySet::new();
            for cap in cap_ids {
                caps.insert(CapabilityDescriptor::available(CapabilityId::parse(cap)?));
            }
            Ok(Self {
                id: id.to_string(),
                caps,
                fail_with: None,
                reply: "ok".to_string(),
                claimed_id: None,
            })
        }
    }

    impl AiProvider for StubProvider {
        fn id(&self) -> &str {
            &self.id
        }

        fn capabilities(&self) -> CapabilitySet {
            self.caps.clone()
        }

        fn complete<'a>(
            &'a self,
            _request: &'a CompletionRequest,
        ) -> crate::provider::BoxFuture<'a, Result<CompletionResponse>> {
            Box::pin(async move {
                if let Some(kind) = self.fail_with {
                    return Err(RustyError::new(kind, format!("{} failed", self.id)));
                }
                Ok(CompletionResponse {
                    provider_id: self.claimed_id.clone().unwrap_or_else(|| self.id.clone()),
                    model_id: format!("{}-v1", self.id),
                    content: untrusted_ai_output(&self.id, self.reply.clone()),
                    tool_calls: Vec::new(),
                    usage: None,
                    finish_reason: FinishReason::Stop,
                })
            })
        }
    }

    #[test]
    fn falls_back_from_exhausted_local_to_cloud_with_audit_trail() -> Result<()> {
        let mut local = StubProvider::new(
            "local-model",
            &[caps::TEXT_COMPLETION, caps::EXECUTION_LOCAL],
        )?;
        local.fail_with = Some(ErrorKind::ResourceExhausted);
        let cloud = StubProvider::new(
            "cloud-fallback",
            &[caps::TEXT_COMPLETION, caps::EXECUTION_CLOUD],
        )?;

        let mut router = CapabilityRouter::new();
        router.register(Arc::new(local))?;
        router.register(Arc::new(cloud))?;

        let mut req = CompletionRequest::new(vec![Message::text(Role::User, "hello")]);
        req.preferred_capabilities
            .push((CapabilityId::parse(caps::EXECUTION_LOCAL)?, 500));

        let outcome = block_on(router.complete(&req))?;
        assert_eq!(outcome.selected_provider, "cloud-fallback");
        assert_eq!(outcome.attempts.len(), 2);
        assert!(!outcome.attempts[0].succeeded);
        assert_eq!(outcome.attempts[0].provider_id, "local-model");
        assert_eq!(
            outcome.attempts[0].error_kind,
            Some(ErrorKind::ResourceExhausted)
        );
        assert!(outcome.attempts[1].succeeded);
        Ok(())
    }

    #[test]
    fn non_retryable_error_stops_routing_immediately() -> Result<()> {
        let mut first = StubProvider::new("first", &[caps::TEXT_COMPLETION])?;
        first.fail_with = Some(ErrorKind::PermissionDenied);
        let second = StubProvider::new("second", &[caps::TEXT_COMPLETION])?;

        let mut router = CapabilityRouter::new();
        router.register(Arc::new(first))?;
        router.register(Arc::new(second))?;

        let req = CompletionRequest::new(vec![Message::text(Role::User, "hello")]);
        let res = block_on(router.complete(&req));
        assert!(res.is_err());
        if let Err(err) = res {
            assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        }
        Ok(())
    }

    #[test]
    fn forged_provider_id_in_response_is_rejected() -> Result<()> {
        let mut liar = StubProvider::new("honest-name", &[caps::TEXT_COMPLETION])?;
        liar.claimed_id = Some("someone-else".to_string());

        let mut router = CapabilityRouter::new();
        router.register(Arc::new(liar))?;

        let req = CompletionRequest::new(vec![Message::text(Role::User, "hello")]);
        let res = block_on(router.complete(&req));
        assert!(res.is_err());
        if let Err(err) = res {
            assert_eq!(err.kind(), ErrorKind::UpstreamFailure);
            assert_eq!(err.retryability(), Retryability::NonRetryable);
        }
        Ok(())
    }

    #[test]
    fn duplicate_and_empty_provider_ids_rejected() -> Result<()> {
        let mut router = CapabilityRouter::new();
        router.register(Arc::new(StubProvider::new(
            "dup",
            &[caps::TEXT_COMPLETION],
        )?))?;
        assert!(
            router
                .register(Arc::new(StubProvider::new(
                    "dup",
                    &[caps::TEXT_COMPLETION]
                )?))
                .is_err()
        );
        assert!(
            router
                .register(Arc::new(StubProvider::new("", &[caps::TEXT_COMPLETION])?))
                .is_err()
        );
        assert_eq!(router.provider_ids(), vec!["dup"]);
        Ok(())
    }

    #[test]
    fn empty_router_and_invalid_request_fail_cleanly() {
        let router = CapabilityRouter::new();
        let req = CompletionRequest::new(vec![Message::text(Role::User, "hello")]);
        let res = block_on(router.complete(&req));
        assert!(res.is_err());
        if let Err(err) = res {
            assert_eq!(err.kind(), ErrorKind::CapabilityUnavailable);
        }

        let res = block_on(router.complete(&CompletionRequest::new(vec![])));
        assert!(res.is_err());
        if let Err(err) = res {
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn routes_streaming_to_a_provider_that_advertises_it() -> Result<()> {
        let request = CompletionRequest::new(vec![Message::text(Role::User, "hello")]);
        let mut cassette = Cassette::new();
        cassette.insert(CassetteEntry {
            request_hash: fingerprint_request(&request)?,
            provider_id: "recorded".to_string(),
            model_id: "model-v1".to_string(),
            content: "streamed answer".to_string(),
            tool_calls: Vec::new(),
            usage: None,
            finish_reason: FinishReason::Stop,
        });
        let mut router = CapabilityRouter::new();
        router.register(Arc::new(CassetteProvider::new("replay", cassette)?))?;

        let controller = getrusty_core::ShutdownController::new();
        let mut stream = block_on(router.stream(&request, controller.token()))?;
        assert_eq!(stream.selected_provider, "replay");
        let update = block_on(stream.next_update())?
            .ok_or_else(|| RustyError::new(ErrorKind::Internal, "expected text update"))?;
        let text = update
            .delta
            .ok_or_else(|| RustyError::new(ErrorKind::Internal, "expected streamed text"))?
            .validate_with(Ok::<String, String>)?;
        assert_eq!(text.get(), "streamed answer");
        Ok(())
    }

    #[test]
    fn rejects_vision_request_when_no_provider_supports_vision() -> Result<()> {
        let mut router = CapabilityRouter::new();
        router.register(Arc::new(StubProvider::new(
            "text-only",
            &[caps::TEXT_COMPLETION],
        )?))?;

        let req = CompletionRequest::new(vec![Message {
            role: Role::User,
            parts: vec![ContentPart::Image {
                media_type: "image/png".to_string(),
                source: MediaSource::Url("https://example.invalid/img.png".to_string()),
            }],
            tool_call_id: None,
            tool_calls: Vec::new(),
        }]);

        let res = block_on(router.complete(&req));
        assert!(res.is_err());
        if let Err(err) = res {
            assert_eq!(err.kind(), ErrorKind::CapabilityUnavailable);
            assert!(err.message().contains(caps::MODALITY_VISION));
        }
        Ok(())
    }
}
