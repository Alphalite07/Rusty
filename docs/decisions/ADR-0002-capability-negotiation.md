# ADR-0002: Capability negotiation over assumption

## Context

Providers (AI backends, runtimes, hosts) differ in what they can
actually do, and the differences are dynamic: a model may lack
tool calling, a runtime may be current-thread only, a GPU may be
heuristic. Hard-coding assumptions produces silent degradation
or late failures.

## Decision

Providers advertise validated, namespaced `CapabilityId`s in a
`CapabilitySet`; consumers state required and preferred
`Requirement`s; `CapabilityNegotiator` ranks candidates
deterministically with explicit rejection diagnostics. Preferred
weight can never outrank native required-capability quality, and
degraded capabilities are labelled as such (for example heuristic
GPU detection) rather than claimed as proven.

## Consequences

- Fallback is explicit and auditable (the AI router records every
  attempt and only falls back on retryable failures).
- Providers must be honest; negotiation cannot authenticate a
  provider's claims. Response identity is verified where
  possible, but honesty remains a trust assumption, documented in
  [SECURITY.md](../../SECURITY.md).
- Capability vocabulary needs governance as it grows; ids are
  validated namespaced strings to keep that manageable.
