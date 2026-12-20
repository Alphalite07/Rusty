# ADR-0005: Heavy integrations are opt-in

## Context

Wasmtime, Arrow, rkyv, Tokio, and especially mistral.rs/candle
are large dependency trees with real attack surface. Defaulting
them on would tax every consumer and expand the default audit
surface; the mistral.rs tree currently even carries accepted
advisories (see [ADR-0001](ADR-0001-supply-chain-cooldown.md)).

## Decision

Heavy integrations are separate crates and/or non-default
features: `wasi-p2`, `sandboxed-tools`, `mistralrs`, `rkyv-ipc`,
`arrow`, runtime adapters, and every facade feature
(`default = []`). Facade feature names must enable what they
promise (for example `runtime` enables the Tokio adapter, not
just the trait crate), and `full` excludes the mistral.rs tree,
which is available separately as `ai-local-mistralrs`.

## Consequences

- Default builds stay small and auditable; feature combinations
  are tested as an explicit matrix rather than a blind powerset.
- Feature-forwarding mistakes are a real failure mode and are
  tested per feature.
- Users must opt in deliberately, including to the advisory
  exposure of the mistral.rs tree.
