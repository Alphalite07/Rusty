# ADR-0004: Runtime-agnostic core, adapters at the edge

## Context

Coupling the foundation to one async runtime forces that runtime
on every consumer and makes `no_std` use impossible. At the same
time, users need real Tokio/smol integration, and naive adapter
abstractions leak (task handles, timers, I/O drivers, driving
semantics differ).

## Decision

`getrusty-core` depends on no runtime; shutdown primitives use only
the standard `Waker` API. `getrusty-runtime` provides a deliberately
small object-safe `RuntimeExecutor` trait (name, capabilities,
detached spawn, boxed `block_on` for `Result<()>`), typed inherent
methods on each adapter, a zero-dependency `block_on` bridge, and
raw-handle escape hatches. Adapter semantic edges are documented
and tested: Tokio current-thread runtimes are driven via
`Runtime::block_on` (the `Handle` variant deadlocks spawned
tasks), nested `block_on` is a structured error rather than a
panic, and smol detached tasks starve until the executor is
driven.

## Consequences

- Core stays `no_std + alloc` compatible and executor-free.
- The trait does not abstract timers, I/O, or task handles;
  code needing those uses the adapter's inherent API or the raw
  runtime. That honesty is preferable to a leaky lowest common
  denominator.
- `async-std` is banned in `deny.toml` (discontinued); adapters
  target maintained runtimes only ([Tokio](https://github.com/tokio-rs/tokio),
  [smol](https://github.com/smol-rs/smol)).
