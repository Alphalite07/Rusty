//! Structured, non-swallowing error model for the Rusty ecosystem.

#[cfg(feature = "std")]
use alloc::boxed::Box;
use alloc::string::String;
use core::convert::Infallible;
use core::fmt;

/// Convenience alias for fallible Rusty operations.
pub type Result<T> = core::result::Result<T, RustyError>;

/// High-level semantic classification of an error for routing, observability,
/// and policy decisions without string-matching error messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum ErrorKind {
    /// Invalid caller input or violated contract precondition.
    InvalidInput,
    /// Required capability is missing or unavailable on all candidate providers.
    CapabilityUnavailable,
    /// Untrusted payload failed validation or policy checks.
    ValidationFailed,
    /// Security boundary, permission, or sandbox policy violation.
    PermissionDenied,
    /// Resource quota (memory, CPU fuel, token budget, rate limit) exhausted.
    ResourceExhausted,
    /// Operation exceeded its configured deadline or epoch budget.
    Timeout,
    /// Operation was cooperatively cancelled via lifecycle shutdown.
    Cancelled,
    /// Upstream provider, transport, or external runtime failure.
    UpstreamFailure,
    /// Configuration is missing, malformed, or internally inconsistent.
    Configuration,
    /// Unexpected internal invariant violation.
    Internal,
}

/// Explicit retry guidance to prevent blind retry storms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum Retryability {
    /// Retrying the identical request will not succeed.
    NonRetryable,
    /// Transient failure; caller may retry with backoff.
    Retryable,
    /// Retryable only after explicit provider/capability fallback.
    FallbackRecommended,
}

#[cfg(feature = "std")]
type BoxedSource = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Canonical error type shared across Rusty subsystem boundaries.
///
/// The message is diagnostic text for humans and logs: never put secret
/// material (API keys, tokens, credentials) in it. Use
/// [`crate::secret::SecretString`] for values that must stay redacted.
pub struct RustyError {
    kind: ErrorKind,
    retryability: Retryability,
    message: String,
    #[cfg(feature = "std")]
    source: Option<BoxedSource>,
}

impl RustyError {
    /// Constructs a new structured error with explicit kind and message.
    #[must_use]
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        let retryability = match kind {
            ErrorKind::Timeout | ErrorKind::UpstreamFailure => Retryability::Retryable,
            ErrorKind::CapabilityUnavailable | ErrorKind::ResourceExhausted => {
                Retryability::FallbackRecommended
            }
            _ => Retryability::NonRetryable,
        };
        Self {
            kind,
            retryability,
            message: message.into(),
            #[cfg(feature = "std")]
            source: None,
        }
    }

    /// Overrides the default retryability classification.
    #[must_use]
    pub const fn with_retryability(mut self, retryability: Retryability) -> Self {
        self.retryability = retryability;
        self
    }

    /// Attaches an underlying error source without swallowing causal history.
    ///
    /// Calling this twice replaces the previously attached source.
    #[cfg(feature = "std")]
    #[must_use]
    pub fn with_source<E>(mut self, source: E) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        self.source = Some(Box::new(source));
        self
    }

    /// Returns the semantic error category.
    #[must_use]
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Returns retry/fallback guidance for automated orchestrators.
    #[must_use]
    pub const fn retryability(&self) -> Retryability {
        self.retryability
    }

    /// Returns the human-readable diagnostic message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Debug for RustyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("RustyError");
        s.field("kind", &self.kind)
            .field("retryability", &self.retryability)
            .field("message", &self.message);
        #[cfg(feature = "std")]
        s.field("source", &self.source);
        s.finish()
    }
}

impl fmt::Display for RustyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{:?}] {}", self.kind, self.message)
    }
}

impl core::error::Error for RustyError {
    #[cfg(feature = "std")]
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|e| e as &(dyn core::error::Error + 'static))
    }
}

/// `Infallible` can never be constructed, so this conversion is unreachable
/// by construction; it exists so `?` works uniformly in fallible code.
impl From<Infallible> for RustyError {
    fn from(never: Infallible) -> Self {
        match never {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_retryability_matches_error_semantics() {
        let timeout = RustyError::new(ErrorKind::Timeout, "deadline exceeded");
        assert_eq!(timeout.retryability(), Retryability::Retryable);

        let missing = RustyError::new(ErrorKind::CapabilityUnavailable, "no gpu");
        assert_eq!(missing.retryability(), Retryability::FallbackRecommended);

        let denied = RustyError::new(ErrorKind::PermissionDenied, "fs blocked");
        assert_eq!(denied.retryability(), Retryability::NonRetryable);
    }

    #[test]
    fn display_and_debug_carry_kind_and_message() {
        use alloc::format;
        let err = RustyError::new(ErrorKind::Configuration, "missing model");
        assert_eq!(format!("{err}"), "[Configuration] missing model");
        assert!(format!("{err:?}").contains("missing model"));
        assert_eq!(err.message(), "missing model");
        assert_eq!(err.kind(), ErrorKind::Configuration);
    }

    #[test]
    fn retryability_can_be_overridden() {
        let err = RustyError::new(ErrorKind::Timeout, "slow")
            .with_retryability(Retryability::NonRetryable);
        assert_eq!(err.retryability(), Retryability::NonRetryable);
    }

    #[cfg(feature = "std")]
    #[test]
    fn preserves_error_source_chain() {
        use std::error::Error;
        let io_err = std::io::Error::new(std::io::ErrorKind::BrokenPipe, "pipe closed");
        let err = RustyError::new(ErrorKind::UpstreamFailure, "transport lost").with_source(io_err);
        assert!(err.source().is_some());
        assert_eq!(err.kind(), ErrorKind::UpstreamFailure);
    }
}
