# Rusty Architecture

Rusty is an alpha (`0.1.0-alpha.1`) Rust workspace for
capability-negotiated, safety-first infrastructure. This document
describes the architecture **as implemented**; planned work lives in
[ROADMAP.md](ROADMAP.md), and known gaps in
[docs/limitations.md](docs/limitations.md).

## Design principles

1. **Capability negotiation over assumption.** Providers advertise
   validated, namespaced capabilities; consumers state required and
   preferred requirements; ranking and fallback are deterministic
   and produce explicit rejection diagnostics.
2. **Taint by type.** Untrusted payloads (AI output, plugin output,
   foreign IPC) are `Untrusted<T>` until an explicit validator
   promotes them to `Validated<T>`. There is no `Deref` shortcut.
3. **Zero ambient authority.** Sandboxed code gets exactly the
   imports its WIT world declares — by default, only bounded
   logging.
4. **Executor and vendor agnosticism at the core.** `rusty-core`
   has no async runtime, HTTP, or tensor dependency. Heavy
   integrations are opt-in features or separate crates.
5. **Escape hatches.** Adapters expose the underlying runtime /
   executor handles; the facade is optional; nothing forces the
   umbrella crate on consumers.
6. **Honest supply chain.** Committed `Cargo.lock`, `cargo-deny`
   policy, a verified dependency publish-age cooldown, and written
   justification for every accepted advisory.

Rusty is deliberately **not** another HTTP framework, async
runtime, GUI toolkit, or tensor engine.

## Crate map and dependency DAG

Ten workspace crates, a cross-crate QA suite
(`tests/workspace-suite`, never published), a standalone fuzz
package, and a standalone example guest. Edges below
are the actual Cargo dependencies (optional edges marked `?`):

```text
rusty (facade, all deps optional)
  ?-> rusty-core, rusty-runtime, rusty-sandbox, rusty-ai,
      rusty-ai-cloud, rusty-ai-local, rusty-interop, rusty-perf

rusty-cli        -> rusty-core, rusty-ai, rusty-ai-local
rusty-ai-cloud   -> rusty-core, rusty-ai
rusty-ai-local   -> rusty-core, (? rusty-ai + mistralrs)
rusty-ai         -> rusty-core, (? rusty-sandbox)
rusty-sandbox    -> rusty-core
rusty-runtime    -> rusty-core, (? tokio, ? smol)
rusty-interop    -> rusty-core, (? rkyv, ? arrow-*)
rusty-perf       -> (no workspace dependencies)
rusty-core       -> (no workspace dependencies)

examples/plugins/wordcount-wasm  (standalone workspace, wasm32-wasip2)
tests/workspace-suite            (QA only, publish = false; dev-deps on
                                  core/ai/sandbox/runtime/interop/perf)
fuzz/                            (standalone cargo-fuzz package, nightly)
```

The graph is acyclic. `rusty-core` is tier 0: `#![forbid(unsafe_code)]`,
`no_std + alloc` compatible with default features disabled, no I/O.
`rusty-perf` is also dependency-free within the workspace (its
histogram and allocator need no core types) and contains the
workspace's only `unsafe` code: one audited delegating
`Allocator` impl. Every other crate forbids `unsafe`; the example
guest is the documented wit-bindgen exception (see
[SECURITY.md](SECURITY.md)).

## Crates

### `rusty-core`
Capability ids/sets/negotiation, structured errors with
retryability, redacted zeroizing secrets, `Untrusted`/`Validated`
taint types with a hardened safe-relative-path validator, and
runtime-agnostic cooperative shutdown (`std` feature).

### `rusty-sandbox`
Wasmtime 48 LTS Component Model host. The `tool-plugin` WIT world
(`wit/rusty-plugin.wit`) imports only bounded host logging;
components declaring any other import are rejected at load. Fresh
store per invocation; fuel, memory, table, epoch wall-clock, log,
and payload quotas; guest output returned as `Untrusted<T>`.
Optional `wasi-p2` grants a null WASI context (clocks/RNG remain
reachable under that grant; never the default).

### `rusty-ai`
Executor-agnostic `AiProvider` trait and `CapabilityRouter` with
deterministic fallback only on retryable failures, taint-enforced
structured JSON extraction, SHA-256-fingerprinted record/replay
cassettes, and optional sandboxed tool execution.

### `rusty-ai-cloud`
Hardened OpenAI-compatible and Anthropic HTTP providers over
reqwest/rustls: HTTPS-or-exact-loopback, no redirects/proxies,
streaming body caps, secret scrubbing, explicit errors for
features a provider cannot honour.

### `rusty-ai-local`
Hardware probing (GPU claims advertised as degraded/heuristic),
a SHA-256-pinning verified model store, and an opt-in in-process
mistral.rs adapter (large tree, off by default).

### `rusty-runtime`
Executor abstraction over `rusty-core` shutdown primitives: a
zero-dependency `block_on` bridge, biased `race_with_shutdown`,
and Tokio (default) / smol adapters. The trait is deliberately
small and object-safe; typed outputs live on inherent adapter
methods, and raw handles are exposed as escape hatches. Known
semantic edges (Tokio current-thread driving, smol detached-task
starvation until driven) are documented in the crate.

### `rusty-interop`
Bounded, CRC32-checksummed framing (corruption detection, **not**
authentication) returning `Untrusted` envelopes; opt-in
bytecheck-validated `rkyv` IPC (pinned `>= 0.8.17`); opt-in Apache
Arrow IPC with stream/batch/column/row/cell quotas.

### `rusty-perf`
Zero-allocation logarithmic latency histogram (percentiles are
bucket upper-bound estimates) and `BoundedAllocator`, a delegating
`core::alloc::Allocator` wrapper enforcing a hard live-byte budget
with atomic telemetry.

### `rusty-cli` (`cargo-rusty`)
`doctor` (toolchain/hardware report), `audit` (supply-chain
configuration checks, `--strict` for CI), and `eval` (cassette
validation/summary). Usable as `cargo rusty …`.

### `rusty` (facade)
Optional feature-gated re-exports. `default = []` pulls nothing;
each feature enables the crate it names plus the sub-features that
name implies (`runtime` enables the Tokio adapter,
`interop-arrow`/`interop-rkyv` the interop backends). `full`
enables everything except the mistral.rs tree, which is separate
(`ai-local-mistralrs`) because of its size.

## Cross-cutting policies

- **MSRV** Rust 1.100.1, Edition 2024 — the oldest toolchain
  actually verified; do not lower it without testing an older one.
- **No fake metadata.** Real authorship (`Anbu Saravanan (Alphalite07)`)
  and repository metadata (`https://github.com/Alphalite07/Rusty`)
  are declared in the manifests; no guessed URLs or contacts are
  ever invented. Every crate is
  `publish = false`: several names (`rusty`, `rusty-core`,
  `rusty-sandbox`, `rusty-ai`, `rusty-cli`) are already taken on
  crates.io by unrelated projects. The publishable family is
  decided — `getrusty` / `getrusty-*`, checked available as a
  full family on 2026-12-19 (not a reservation) — and renaming
  is release-prep work before any 0.1.0 publish. The project and
  GitHub repository name stays Rusty.
- **Dependency cooldown.** `.cargo/config.toml` sets
  `[registry] global-min-publish-age = "7 days"` (verified
  recognised by cargo 1.100.1): newly resolved versions must have
  been published for a week. Urgent-fix override procedure is
  documented in that file and
  [ADR-0001](docs/decisions/ADR-0001-supply-chain-cooldown.md).
- **Licence** dual MIT OR Apache-2.0, with licence files at the
  root and in every crate.

See [docs/decisions/](docs/decisions/README.md) for the decision
records behind these choices and
[docs/REFERENCES.md](docs/REFERENCES.md) for upstream specifications
and repositories.
