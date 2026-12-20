//! Explicit capability discovery, requirement modeling, and deterministic
//! fallback negotiation across heterogeneous runtimes, hardware, and AI providers.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use crate::error::{ErrorKind, Result, RustyError};

/// Validated, namespaced capability identifier (e.g. `ai.inference.streaming`,
/// `ai.output.grammar_constrained`, `sandbox.wasi.p2`, `hw.gpu.cuda`).
///
/// Format invariant: at least two dot-separated segments, at most 128
/// bytes total. Each segment starts and ends with a lowercase ASCII
/// letter or digit and otherwise contains only lowercase ASCII letters,
/// digits, underscores, or hyphens (for example `ai.inference.streaming`
/// or `sandbox.wasi.p2`).
///
/// The invariant holds for every construction path, including
/// deserialization: the `serde` implementation validates through
/// [`CapabilityId::parse`] instead of trusting the wire format.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CapabilityId(String);

impl CapabilityId {
    /// Parses and validates a namespaced capability identifier.
    ///
    /// # Errors
    /// Returns [`ErrorKind::InvalidInput`] if the identifier is empty,
    /// contains empty segments, or includes disallowed characters.
    pub fn parse(raw: impl AsRef<str>) -> Result<Self> {
        let s = raw.as_ref();
        if s.is_empty() || s.len() > 128 {
            return Err(RustyError::new(
                ErrorKind::InvalidInput,
                format!("capability id length invalid (at most 128 bytes): '{s}'"),
            ));
        }

        let mut segment_count = 0usize;
        for segment in s.split('.') {
            segment_count += 1;
            let bytes = segment.as_bytes();
            let valid = !bytes.is_empty()
                && bytes
                    .first()
                    .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                && bytes
                    .last()
                    .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                && bytes.iter().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-'
                });
            if !valid {
                return Err(RustyError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid segment '{segment}' in capability id '{s}'"),
                ));
            }
        }

        if segment_count < 2 {
            return Err(RustyError::new(
                ErrorKind::InvalidInput,
                format!("capability id must be namespaced (e.g. 'domain.feature'): '{s}'"),
            ));
        }

        Ok(Self(s.to_string()))
    }

    /// Returns the string slice representation of the capability identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CapabilityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for CapabilityId {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> core::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for CapabilityId {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> core::result::Result<Self, D::Error> {
        let raw = <String as serde::Deserialize>::deserialize(deserializer)?;
        Self::parse(&raw).map_err(|err| serde::de::Error::custom(err.message()))
    }
}

/// Runtime availability status of a declared capability.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum CapabilityStatus {
    /// Fully supported with native fidelity.
    Available,
    /// Supported through an explicit fallback or degraded path (e.g. CPU
    /// fallback or prompt-enforced JSON instead of grammar-masked decoding).
    Degraded {
        /// Human-readable reason explaining the degradation.
        reason: String,
    },
    /// Explicitly unsupported on this provider/platform.
    Unavailable {
        /// Human-readable reason explaining why it cannot be used.
        reason: String,
    },
}

impl CapabilityStatus {
    /// Returns `true` if the capability can be executed (either natively or degraded).
    #[must_use]
    pub const fn is_usable(&self) -> bool {
        matches!(self, Self::Available | Self::Degraded { .. })
    }
}

/// Metadata describing one capability advertised by a backend or runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct CapabilityDescriptor {
    /// Unique namespaced identifier.
    pub id: CapabilityId,
    /// Availability state.
    pub status: CapabilityStatus,
    /// Structured attributes (e.g., `max_context_tokens`, `backend = "metal"`).
    pub attributes: BTreeMap<String, String>,
}

impl CapabilityDescriptor {
    /// Creates an [`CapabilityStatus::Available`] descriptor.
    #[must_use]
    pub fn available(id: CapabilityId) -> Self {
        Self {
            id,
            status: CapabilityStatus::Available,
            attributes: BTreeMap::new(),
        }
    }

    /// Creates a [`CapabilityStatus::Degraded`] descriptor.
    #[must_use]
    pub fn degraded(id: CapabilityId, reason: impl Into<String>) -> Self {
        Self {
            id,
            status: CapabilityStatus::Degraded {
                reason: reason.into(),
            },
            attributes: BTreeMap::new(),
        }
    }

    /// Creates an [`CapabilityStatus::Unavailable`] descriptor.
    #[must_use]
    pub fn unavailable(id: CapabilityId, reason: impl Into<String>) -> Self {
        Self {
            id,
            status: CapabilityStatus::Unavailable {
                reason: reason.into(),
            },
            attributes: BTreeMap::new(),
        }
    }

    /// Attaches a deterministic key-value attribute to the descriptor.
    #[must_use]
    pub fn with_attr(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.attributes.insert(key.into(), value.into());
        self
    }
}

/// Deterministic set of capabilities advertised by a single provider or
/// host.
///
/// Invariant: every entry is keyed by its own descriptor's
/// [`CapabilityDescriptor::id`]. Insertion maintains this by
/// construction, and deserialization rejects payloads that violate it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CapabilitySet {
    entries: BTreeMap<CapabilityId, CapabilityDescriptor>,
}

#[cfg(feature = "serde")]
impl serde::Serialize for CapabilitySet {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> core::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut state = serializer.serialize_struct("CapabilitySet", 1)?;
        state.serialize_field("entries", &self.entries)?;
        state.end()
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for CapabilitySet {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> core::result::Result<Self, D::Error> {
        #[derive(serde::Deserialize)]
        struct Wire {
            entries: BTreeMap<CapabilityId, CapabilityDescriptor>,
        }

        let wire = <Wire as serde::Deserialize>::deserialize(deserializer)?;
        for (key, descriptor) in &wire.entries {
            if key != &descriptor.id {
                return Err(serde::de::Error::custom(format!(
                    "capability set entry key '{key}' does not match descriptor id '{}'",
                    descriptor.id
                )));
            }
        }
        Ok(Self {
            entries: wire.entries,
        })
    }
}

impl CapabilitySet {
    /// Creates an empty capability set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a capability descriptor, replacing any existing entry
    /// with the same id. Returns `&mut Self` so insertions can be
    /// chained.
    pub fn insert(&mut self, descriptor: CapabilityDescriptor) -> &mut Self {
        self.entries.insert(descriptor.id.clone(), descriptor);
        self
    }

    /// Looks up a capability descriptor by identifier.
    #[must_use]
    pub fn get(&self, id: &CapabilityId) -> Option<&CapabilityDescriptor> {
        self.entries.get(id)
    }

    /// Iterates over all declared descriptors in deterministic sorted
    /// order.
    pub fn iter(&self) -> impl Iterator<Item = (&CapabilityId, &CapabilityDescriptor)> {
        self.entries.iter()
    }

    /// Returns `true` if the set advertises `id` (in any status,
    /// including [`CapabilityStatus::Unavailable`]).
    #[must_use]
    pub fn contains(&self, id: &CapabilityId) -> bool {
        self.entries.contains_key(id)
    }

    /// Number of advertised capabilities.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no capabilities are advertised.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Caller's capability requirement for provider negotiation.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Requirement {
    /// Provider MUST satisfy this capability (optionally rejecting degraded mode).
    Required {
        /// Target capability identifier.
        id: CapabilityId,
        /// If `false`, only [`CapabilityStatus::Available`] satisfies this requirement.
        allow_degraded: bool,
    },
    /// Provider is ranked higher if it supports this capability, but may still
    /// be selected with explicit degradation notes if absent.
    Preferred {
        /// Target capability identifier.
        id: CapabilityId,
        /// Relative ranking bonus when natively available (half, rounded
        /// down, if degraded). Preferred bonuses only break ties between
        /// candidates of equal required-capability quality; no weight,
        /// however large, can make a degraded required capability
        /// outrank a natively available one.
        weight: u32,
    },
}

/// Diagnostic trace of why a candidate provider was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectionReason {
    /// Candidate identifier.
    pub provider_name: String,
    /// Unsatisfied requirements explaining the rejection.
    pub missing_requirements: Vec<String>,
}

/// Ranked candidate produced by [`CapabilityNegotiator::plan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedCandidate<P> {
    /// Human-readable provider identifier.
    pub provider_name: String,
    /// The candidate provider payload, moved out of the input list.
    pub provider: P,
    /// Deterministic ranking score (higher is better). The exact
    /// encoding is an implementation detail and may change between
    /// releases; compare scores only within a single plan.
    pub score: u64,
    /// Warnings for any capabilities running in degraded or missing-preferred state.
    pub degradation_notes: Vec<String>,
}

/// Ordered execution plan containing the best match plus ranked fallback candidates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiationPlan<P> {
    /// Candidates satisfying all hard requirements, sorted best-first.
    pub ranked_candidates: Vec<SelectedCandidate<P>>,
    /// Candidates excluded due to unsatisfied hard requirements.
    pub rejected_candidates: Vec<RejectionReason>,
}

impl<P> NegotiationPlan<P> {
    /// Returns the highest-ranked provider satisfying all requirements.
    #[must_use]
    pub fn primary(&self) -> Option<&SelectedCandidate<P>> {
        self.ranked_candidates.first()
    }

    /// Returns fallback candidates in descending preference order.
    #[must_use]
    pub fn fallbacks(&self) -> &[SelectedCandidate<P>] {
        if self.ranked_candidates.len() > 1 {
            &self.ranked_candidates[1..]
        } else {
            &[]
        }
    }
}

/// Deterministic capability negotiator supporting ranked fallback routing.
#[derive(Debug, Default)]
pub struct CapabilityNegotiator;

impl CapabilityNegotiator {
    /// Evaluates candidate providers against `requirements` and returns
    /// a ranked execution plan, or an actionable
    /// [`ErrorKind::CapabilityUnavailable`] error if zero candidates
    /// satisfy all hard requirements.
    ///
    /// With no requirements, every candidate qualifies and registration
    /// order is preserved. Duplicate requirements are evaluated (and
    /// scored) once per occurrence, so callers should deduplicate if
    /// that is not intended.
    ///
    /// # Errors
    /// Returns [`ErrorKind::CapabilityUnavailable`] listing every rejected
    /// candidate and its missing requirements when no provider qualifies.
    pub fn plan<P>(
        candidates: Vec<(String, CapabilitySet, P)>,
        requirements: &[Requirement],
    ) -> Result<NegotiationPlan<P>> {
        if candidates.is_empty() {
            return Err(RustyError::new(
                ErrorKind::CapabilityUnavailable,
                "cannot negotiate capabilities: zero candidate providers registered",
            ));
        }

        let mut ranked = Vec::new();
        let mut rejected = Vec::new();

        for (index, (name, caps, provider)) in candidates.into_iter().enumerate() {
            let evaluation = evaluate(&caps, requirements);
            if evaluation.missing.is_empty() {
                // Public score encodes the same lexicographic order used
                // for ranking: required quality in the high bits,
                // preferred score (saturating) in the low 32 bits.
                let score = evaluation
                    .required_quality
                    .saturating_mul(1 << 32)
                    .saturating_add(evaluation.preferred_score.min(u64::from(u32::MAX)));
                ranked.push((
                    evaluation.required_quality,
                    evaluation.preferred_score,
                    index,
                    SelectedCandidate {
                        provider_name: name,
                        provider,
                        score,
                        degradation_notes: evaluation.notes,
                    },
                ));
            } else {
                rejected.push(RejectionReason {
                    provider_name: name,
                    missing_requirements: evaluation.missing,
                });
            }
        }

        if ranked.is_empty() {
            let summary = rejected
                .iter()
                .map(|r| {
                    format!(
                        "{}: [{}]",
                        r.provider_name,
                        r.missing_requirements.join("; ")
                    )
                })
                .collect::<Vec<_>>()
                .join(" | ");
            return Err(RustyError::new(
                ErrorKind::CapabilityUnavailable,
                format!("no provider satisfied required capabilities: {summary}"),
            ));
        }

        // Deterministic sort: best required quality first, then highest
        // preferred score, preserving registration order on exact ties.
        ranked.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| a.2.cmp(&b.2))
        });

        Ok(NegotiationPlan {
            ranked_candidates: ranked.into_iter().map(|(_, _, _, c)| c).collect(),
            rejected_candidates: rejected,
        })
    }
}

/// Outcome of checking one candidate against the requirements.
///
/// Ranking is lexicographic: `required_quality` is the primary tier and
/// `preferred_score` only breaks ties within it, so a large preferred
/// weight can never mask a degraded required capability.
struct Evaluation {
    missing: Vec<String>,
    notes: Vec<String>,
    required_quality: u64,
    preferred_score: u64,
}

fn evaluate(caps: &CapabilitySet, requirements: &[Requirement]) -> Evaluation {
    let mut evaluation = Evaluation {
        missing: Vec::new(),
        notes: Vec::new(),
        required_quality: 0,
        preferred_score: 0,
    };

    for req in requirements {
        match req {
            Requirement::Required { id, allow_degraded } => match caps.get(id) {
                Some(CapabilityDescriptor {
                    status: CapabilityStatus::Available,
                    ..
                }) => {
                    evaluation.required_quality = evaluation.required_quality.saturating_add(2);
                }
                Some(CapabilityDescriptor {
                    status: CapabilityStatus::Degraded { reason },
                    ..
                }) if *allow_degraded => {
                    evaluation.required_quality = evaluation.required_quality.saturating_add(1);
                    evaluation
                        .notes
                        .push(format!("required '{id}' degraded: {reason}"));
                }
                Some(CapabilityDescriptor {
                    status: CapabilityStatus::Degraded { reason },
                    ..
                }) => {
                    evaluation.missing.push(format!(
                        "'{id}' is degraded ('{reason}') and allow_degraded=false"
                    ));
                }
                Some(CapabilityDescriptor {
                    status: CapabilityStatus::Unavailable { reason },
                    ..
                }) => {
                    evaluation
                        .missing
                        .push(format!("'{id}' unavailable: {reason}"));
                }
                None => {
                    evaluation.missing.push(format!("'{id}' not advertised"));
                }
            },
            Requirement::Preferred { id, weight } => match caps.get(id) {
                Some(CapabilityDescriptor {
                    status: CapabilityStatus::Available,
                    ..
                }) => {
                    evaluation.preferred_score = evaluation
                        .preferred_score
                        .saturating_add(u64::from(*weight));
                }
                Some(CapabilityDescriptor {
                    status: CapabilityStatus::Degraded { reason },
                    ..
                }) => {
                    evaluation.preferred_score = evaluation
                        .preferred_score
                        .saturating_add(u64::from(*weight) / 2);
                    evaluation
                        .notes
                        .push(format!("preferred '{id}' degraded: {reason}"));
                }
                Some(CapabilityDescriptor {
                    status: CapabilityStatus::Unavailable { reason },
                    ..
                }) => {
                    evaluation
                        .notes
                        .push(format!("preferred '{id}' unavailable: {reason}"));
                }
                None => {
                    evaluation.notes.push(format!("preferred '{id}' omitted"));
                }
            },
        }
    }

    evaluation
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn capability_id_rejects_malformed_inputs() {
        for invalid in [
            "",
            "single",
            "ai..streaming",
            "AI.Upper",
            ".ai.streaming",
            "ai.streaming.",
            "ai.-streaming",
            "ai.streaming-",
            "ai._streaming",
            "ai.streaming_",
            "ai.strea ming",
            "ai/streaming",
        ] {
            assert!(
                CapabilityId::parse(invalid).is_err(),
                "expected {invalid:?} to be rejected"
            );
        }
        // 129 bytes exceeds the limit even though every segment is valid.
        let too_long = alloc::format!("a.{}", "b".repeat(127));
        assert!(CapabilityId::parse(&too_long).is_err());
        for valid in [
            "ai.inference.streaming",
            "sandbox.wasi.p2",
            "a.b",
            "hw.gpu-2",
        ] {
            assert!(
                CapabilityId::parse(valid).is_ok(),
                "expected {valid:?} to be accepted"
            );
        }
    }

    #[test]
    fn preferred_weight_cannot_outrank_native_required_capability() {
        let required = CapabilityId::parse("ai.inference.streaming").ok();
        let preferred = CapabilityId::parse("ai.output.grammar").ok();
        let (Some(required), Some(preferred)) = (required, preferred) else {
            return;
        };

        let mut degraded_but_preferred = CapabilitySet::new();
        degraded_but_preferred
            .insert(CapabilityDescriptor::degraded(
                required.clone(),
                "fallback path",
            ))
            .insert(CapabilityDescriptor::available(preferred.clone()));

        let mut native = CapabilitySet::new();
        native.insert(CapabilityDescriptor::available(required.clone()));

        let plan = CapabilityNegotiator::plan(
            vec![
                ("degraded".to_string(), degraded_but_preferred, 1_u8),
                ("native".to_string(), native, 2_u8),
            ],
            &[
                Requirement::Required {
                    id: required,
                    allow_degraded: true,
                },
                Requirement::Preferred {
                    id: preferred,
                    weight: u32::MAX,
                },
            ],
        );
        assert!(plan.is_ok());
        if let Ok(plan) = plan {
            assert_eq!(plan.primary().map(|p| p.provider), Some(2_u8));
            assert_eq!(plan.fallbacks()[0].provider, 1_u8);
        }
    }

    #[test]
    fn empty_requirements_preserve_registration_order() {
        let plan = CapabilityNegotiator::plan(
            vec![
                ("first".to_string(), CapabilitySet::new(), 1_u8),
                ("second".to_string(), CapabilitySet::new(), 2_u8),
            ],
            &[],
        );
        assert!(plan.is_ok());
        if let Ok(plan) = plan {
            assert_eq!(plan.primary().map(|p| p.provider), Some(1_u8));
            assert_eq!(plan.fallbacks()[0].provider, 2_u8);
            assert_eq!(plan.rejected_candidates.len(), 0);
        }
    }

    #[test]
    fn capability_set_accessors() {
        let id = CapabilityId::parse("ai.inference.streaming").ok();
        let Some(id) = id else { return };
        let mut set = CapabilitySet::new();
        assert!(set.is_empty());
        assert_eq!(set.len(), 0);
        assert!(!set.contains(&id));
        set.insert(CapabilityDescriptor::available(id.clone()));
        assert!(!set.is_empty());
        assert_eq!(set.len(), 1);
        assert!(set.contains(&id));
        // Re-inserting the same id replaces rather than duplicates.
        set.insert(CapabilityDescriptor::unavailable(id, "offline"));
        assert_eq!(set.len(), 1);
    }

    #[test]
    fn negotiator_ranks_native_above_degraded_and_builds_fallback_chain() {
        let streaming = CapabilityId::parse("ai.inference.streaming").ok();
        let grammar = CapabilityId::parse("ai.output.grammar_constrained").ok();
        let (Some(streaming), Some(grammar)) = (streaming, grammar) else {
            return;
        };

        let mut cpu_only = CapabilitySet::new();
        cpu_only
            .insert(CapabilityDescriptor::available(streaming.clone()))
            .insert(CapabilityDescriptor::degraded(
                grammar.clone(),
                "prompt-enforced JSON schema fallback",
            ));

        let mut gpu_backed = CapabilitySet::new();
        gpu_backed
            .insert(CapabilityDescriptor::available(streaming.clone()))
            .insert(CapabilityDescriptor::available(grammar.clone()));

        let mut legacy = CapabilitySet::new();
        legacy.insert(CapabilityDescriptor::unavailable(
            streaming.clone(),
            "batch-only endpoint",
        ));

        let reqs = vec![
            Requirement::Required {
                id: streaming,
                allow_degraded: false,
            },
            Requirement::Preferred {
                id: grammar,
                weight: 100,
            },
        ];

        let plan = CapabilityNegotiator::plan(
            vec![
                ("local-cpu".to_string(), cpu_only, 1u8),
                ("local-gpu".to_string(), gpu_backed, 2u8),
                ("legacy".to_string(), legacy, 3u8),
            ],
            &reqs,
        );

        assert!(plan.is_ok());
        if let Ok(plan) = plan {
            assert_eq!(plan.primary().map(|p| p.provider), Some(2u8));
            assert_eq!(plan.fallbacks().len(), 1);
            assert_eq!(plan.fallbacks()[0].provider, 1u8);
            assert_eq!(plan.fallbacks()[0].degradation_notes.len(), 1);
            assert_eq!(plan.rejected_candidates.len(), 1);
            assert_eq!(plan.rejected_candidates[0].provider_name, "legacy");
        }
    }

    #[test]
    fn negotiator_fails_with_actionable_diagnostics_when_all_rejected() {
        let cap = CapabilityId::parse("sandbox.wasi.p2").ok();
        let Some(cap) = cap else { return };

        let empty = CapabilitySet::new();
        let res = CapabilityNegotiator::plan(
            vec![("host-a".to_string(), empty, ())],
            &[Requirement::Required {
                id: cap,
                allow_degraded: false,
            }],
        );
        assert!(res.is_err());
        if let Err(err) = res {
            assert_eq!(err.kind(), ErrorKind::CapabilityUnavailable);
            assert!(err.message().contains("host-a"));
            assert!(err.message().contains("sandbox.wasi.p2"));
        }
    }
    #[cfg(feature = "serde")]
    #[test]
    fn capability_id_serde_round_trip_and_validation() {
        let id = CapabilityId::parse("ai.inference.streaming").ok();
        let Some(id) = id else { return };
        let json = serde_json::to_string(&id);
        assert!(json.is_ok());
        if let Ok(json) = json {
            assert_eq!(json, "\"ai.inference.streaming\"");
            let back: core::result::Result<CapabilityId, _> = serde_json::from_str(&json);
            assert_eq!(back.ok(), Some(id));
        }
        // Deserialization must not bypass `parse` validation.
        for invalid in ["\"AI.Upper\"", "\"single\"", "\"ai..streaming\"", "42"] {
            let parsed: core::result::Result<CapabilityId, _> = serde_json::from_str(invalid);
            assert!(parsed.is_err(), "expected {invalid} to be rejected");
        }
    }

    #[cfg(feature = "serde")]
    #[test]
    fn capability_set_serde_round_trip_and_key_consistency() {
        let id = CapabilityId::parse("ai.inference.streaming").ok();
        let Some(id) = id else { return };
        let mut set = CapabilitySet::new();
        set.insert(CapabilityDescriptor::degraded(id, "cpu fallback").with_attr("backend", "cpu"));
        let json = serde_json::to_string(&set);
        assert!(json.is_ok());
        if let Ok(json) = json {
            let back: core::result::Result<CapabilitySet, _> = serde_json::from_str(&json);
            assert_eq!(back.ok(), Some(set));
        }

        // A payload whose map key disagrees with the descriptor id must
        // be rejected, not silently trusted.
        let mismatched = concat!(
            "{\"entries\":{\"ai.other\":{\"id\":\"ai.inference.streaming\",",
            "\"status\":\"Available\",\"attributes\":{}}}}"
        );
        let parsed: core::result::Result<CapabilitySet, _> = serde_json::from_str(mismatched);
        assert!(parsed.is_err());

        // And an invalid capability id inside a set must be rejected.
        let invalid_id = concat!(
            "{\"entries\":{\"BAD ID\":{\"id\":\"BAD ID\",",
            "\"status\":\"Available\",\"attributes\":{}}}}"
        );
        let parsed: core::result::Result<CapabilitySet, _> = serde_json::from_str(invalid_id);
        assert!(parsed.is_err());
    }
}
