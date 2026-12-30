# Rusty

[![CI](https://github.com/Alphalite07/Rusty/actions/workflows/ci.yml/badge.svg)](https://github.com/Alphalite07/Rusty/actions/workflows/ci.yml)
[![Hardening](https://github.com/Alphalite07/Rusty/actions/workflows/hardening.yml/badge.svg)](https://github.com/Alphalite07/Rusty/actions/workflows/hardening.yml)

Rusty is an early-stage Rust workspace for capability-negotiated,
safety-first infrastructure: explicit discovery of what a provider or
host can actually do, deterministic fallback when it can't, and
type-level guardrails for secrets and untrusted (for example
AI-generated) payloads.

> **Status: alpha (`0.1.0-alpha.1`).** The public API will change.
> Nothing here is published to crates.io, and every crate is marked
> `publish = false`: five of the `rusty-*` names are already taken
> on crates.io by unrelated projects. The publishable name family
> is decided — **`getrusty`** (`getrusty`, `getrusty-core`,
> `getrusty-sandbox`, `getrusty-ai`, `getrusty-ai-cloud`,
> `getrusty-ai-local`, `getrusty-cli`, `getrusty-runtime`,
> `getrusty-interop`, `getrusty-perf`), checked available as a
> full family on crates.io on 2026-12-19 (availability is not a
> reservation). Renaming the crates to `getrusty-*` is
> release-prep work before any 0.1.0 publish; until then the
> crates keep their `rusty-*` names. The project and GitHub
> repository name stays **Rusty**. The workspace is verified locally on Linux
> x86_64 and Windows x86_64; the CI
> workflow in [`.github/workflows/ci.yml`](.github/workflows/ci.yml) additionally targets
> macOS but has not run on GitHub yet. See
> [ARCHITECTURE.md](ARCHITECTURE.md),
> [docs/limitations.md](docs/limitations.md),
> [docs/getting-started.md](docs/getting-started.md), and
> [docs/REFERENCES.md](docs/REFERENCES.md).

## What's here

Ten crates, a cross-crate QA suite, fuzz targets, and an example
guest, in dependency order.
`rusty-core` and `rusty-perf` depend on nothing else in the
workspace; `rusty-sandbox`, `rusty-ai`, `rusty-runtime`, and
`rusty-interop` depend on `rusty-core` (and `rusty-ai` optionally
on `rusty-sandbox`); `rusty-ai-cloud` and the optional `mistralrs`
adapter in `rusty-ai-local` implement `rusty-ai`'s provider trait;
`rusty-cli` is the `cargo-rusty` developer tool; `rusty` is an
optional feature-gated facade over the rest.

| Path | Package | Role |
| --- | --- | --- |
| `crates/rusty-core` | `rusty-core` | Tier-0: capabilities, errors, secrets, taint, shutdown (`no_std + alloc`) |
| `crates/rusty-sandbox` | `rusty-sandbox` | Wasmtime 48 zero-WASI component sandbox |
| `crates/rusty-ai` | `rusty-ai` | Capability router, structured output, cassettes, sandboxed tools |
| `crates/rusty-ai-cloud` | `rusty-ai-cloud` | OpenAI-compatible and Anthropic HTTP providers |
| `crates/rusty-ai-local` | `rusty-ai-local` | Hardware probing, verified model store, opt-in mistral.rs |
| `crates/rusty-runtime` | `rusty-runtime` | Executor abstraction, Tokio/smol adapters |
| `crates/rusty-interop` | `rusty-interop` | Framing, rkyv IPC, Arrow IPC |
| `crates/rusty-perf` | `rusty-perf` | Latency histogram, bounded allocator |
| `crates/rusty-cli` | `rusty-cli` | `cargo-rusty` (`doctor`, `audit`, `eval`) |
| `crates/rusty` | `rusty` | Opt-in facade |
| `tests/workspace-suite` | `rusty-workspace-suite` | Cross-crate QA and benchmarks (never published) |
| `examples/plugins/wordcount-wasm` | `wordcount-wasm` | Standalone `wasm32-wasip2` guest |
| `fuzz/` | `rusty-fuzz` | Standalone cargo-fuzz package (nightly) |

### `rusty-core`

The tier-0 foundation:

- **Capability negotiation** (`capability`): validated, namespaced
  `CapabilityId`s (for example `ai.inference.streaming`), providers
  advertising a `CapabilitySet`, and a `CapabilityNegotiator` that
  ranks candidates against required/preferred requirements with a
  deterministic fallback chain and explicit rejection diagnostics.
  Preferred weight can never mask a degraded required capability.
- **Structured errors** (`error`): `RustyError` with a semantic
  `ErrorKind`, explicit `Retryability` guidance, and (with `std`)
  source-chain preservation.
- **Redacted secrets** (`secret`): `SecretString` / `SecretBytes`
  that never print their contents, are zeroized on drop, compare in
  constant time with respect to their contents, and are deliberately
  not serializable.
- **Taint tracking** (`taint`): `Untrusted<T>` payloads that cannot be
  used — or even debug-printed — until an explicit validator promotes
  them to `Validated<T>`, plus a hardened safe-relative-path validator.
- **Lifecycle** (`lifecycle`, `std` only): runtime-agnostic
  cooperative shutdown (`ShutdownController` / `ShutdownToken` /
  `ShutdownFuture`) built only on the standard `Waker` API.

`#![forbid(unsafe_code)]`, no async-runtime coupling, no I/O, and
`no_std` + `alloc` compatible with default features disabled.

### `rusty-sandbox`

Capability-scoped WebAssembly isolation for plugins and AI agent
tools, on Wasmtime 48 LTS:

- The `tool-plugin` WIT world (`wit/rusty-plugin.wit`) imports only a
  bounded host-log channel. A component declaring any other import —
  filesystem, sockets, HTTP, environment, clocks, random — is
  rejected at load time, before any guest code runs.
- Every invocation runs in a fresh store under per-invocation quotas:
  linear memory, tables, deterministic CPU fuel, wall-clock epoch
  timeout, host-log flood caps, and input/output/metadata payload
  caps. Guest outputs are returned as `Untrusted<T>`.
- A narrow core-module guard (`CoreModuleSandbox`) runs pure
  `(i32) -> i32` functions from import-free core modules under the
  same quotas.
- The optional `wasi-p2` feature grants a null WASI Preview 2 context
  (no env, arguments, preopens, or network). Host clocks and RNG
  remain reachable under that grant, so this is not deterministic or
  zero-authority execution; it is never the default.

### `rusty-ai`

Provider-agnostic AI routing with taint-enforced outputs. This crate
contains no provider SDK, HTTP client, or tensor engine; concrete
adapters live in `rusty-ai-cloud` and `rusty-ai-local`.

- **`CapabilityRouter`** derives capability requirements from each
  request (modalities, tool calling, structured-output strictness,
  caller preferences), ranks registered `AiProvider`s, and falls back
  deterministically — only on retryable failures, never leaking a
  non-retryable (invalid/unauthorized) request to a second provider.
  Every attempt is recorded in an audit trail.
- **Structured outputs**: `extract_validated_json` promotes untrusted
  model text to `Validated<T>` only if it is exactly bare or cleanly
  fenced JSON matching the target type.
- **Record/replay cassettes**: deterministic offline responses keyed
  by SHA-256 fingerprints of canonical request JSON, with integrity
  validation, for zero-API-key CI regression tests. Cassettes contain
  raw model output — treat them as potentially sensitive.
- **Multi-turn tool history and streaming**: assistant tool calls are
  correlated with required tool results, while provider-neutral
  streams keep each generated text delta inside `Untrusted<String>`.
- **Sandboxed tools** (`sandboxed-tools` feature): model tool calls
  are allowlist-checked and executed exclusively inside
  `rusty-sandbox` component sandboxes; outputs return still tainted.

Requests are validated before routing, and responses claiming a
different provider id than the provider that was called are rejected.

### `rusty-ai-cloud`

Hardened HTTP providers implementing `AiProvider`: an
OpenAI-compatible `/chat/completions` adapter (OpenAI, OpenRouter,
Groq, vLLM, Ollama, …) and a native Anthropic Messages adapter, over
`reqwest` with pure-Rust TLS (`rustls`, no OpenSSL).

- HTTPS is required; plaintext HTTP is accepted only for an exact
  loopback host (`localhost`, `127.0.0.1`, `[::1]`) when explicitly
  opted in, and URL validation rejects userinfo, queries, fragments,
  and non-canonical host forms that could smuggle a different host
  past the check. Redirects and environment proxies are disabled so
  credentials cannot be bounced to another origin.
- API keys are `SecretString`s, validated against header injection,
  scrubbed from upstream error text, and never debug-printed.
- Response bodies are capped while streaming (4 MiB success);
  upstream errors are classified into `RustyError` kinds and
  retryability so the router's fallback policy works.
- Features a provider cannot honour (audio and strict
  grammar-constrained decoding) return an explicit error instead of
  being silently dropped. Anthropic JSON-schema output is opt-in in
  `AnthropicConfig` and must match the configured model's support.
- Prior assistant tool calls are encoded in each provider's native
  history format. Cloud SSE streaming is bounded and observes
  cooperative shutdown.

### `rusty-ai-local`

Local-execution infrastructure:

- **Hardware probing** (`hardware`): CPU/SIMD detection and
  heuristic GPU detection (Metal/CUDA/ROCm) honouring the usual
  visibility environment variables. GPU capabilities are advertised
  as *degraded/heuristic*, never as proven-usable, because no device
  context is created.
- **Verified model store** (`model_store`): root-confined,
  symlink-aware resolution of model artifacts with streaming SHA-256
  pinning and format-header sanity checks (GGUF, Safetensors with a
  fully parsed JSON header, ONNX protobuf prefix) before any file is
  handed to an inference engine. Header checks are sanity checks, not
  full format validation.
- **Optional `mistralrs` adapter** (feature `mistralrs`, off by
  default): in-process local inference via mistral.rs 0.8. It pulls a
  large dependency tree, so default consumers never pay for it. Two
  documented upstream-compatibility pins in its `Cargo.toml` are
  needed for that tree to compile at all today; revisit them on
  every mistral.rs upgrade.

### `rusty-cli` (`cargo-rusty`)

Developer tooling, usable as `cargo rusty …` or directly:

- `doctor` — toolchain, fast linkers, sccache, `target/` size, and
  hardware profile, human or `--json` output. Tools are located by
  PATH search, never executed just to check existence.
- `audit` — supply-chain policy checks against the workspace
  (`deny.toml` gates, committed `Cargo.lock`, `publish = false`
  posture, cargo-deny availability, and the dependency publish-age
  cooldown). `--strict` exits non-zero on any warning. It checks
  for the real `[registry] global-min-publish-age` Cargo key
  (verified on cargo 1.100.1) and calls out the unrecognised
  `min-publish-age` spelling as false protection.
- `eval` — validates and summarises a recorded `rusty-ai` cassette
  (size-capped read, integrity validation, token/tool totals).

### `rusty-runtime`

Executor abstraction over `rusty-core`'s shutdown primitives: a
zero-dependency `block_on` bridge (park/unpark), biased
`race_with_shutdown`, and Tokio (default) / smol adapters behind a
deliberately small object-safe trait, with raw-handle escape
hatches. Semantic edges are documented and tested: nested
`block_on` is a structured error, not a panic; owned current-thread
Tokio runtimes are driven so spawned tasks progress; smol detached
tasks starve until the executor is driven; detached tasks spawned
after runtime shutdown may never run and Tokio cannot report that.

### `rusty-interop`

Cross-process/polyglot data plane: size-bounded, CRC32-checksummed
framing returning `Untrusted` envelopes (CRC32 detects corruption;
it is **not** authentication), opt-in bytecheck-validated `rkyv`
IPC (pinned `>= 0.8.17`), and opt-in Apache Arrow IPC with
stream/batch/column/row/cell quotas. Language bindings are not
reimplemented here.

### `rusty-perf`

Zero-allocation logarithmic latency histogram (percentiles are
bucket upper-bound estimates) and `BoundedAllocator`, a delegating
`core::alloc::Allocator` wrapper enforcing a hard live-byte budget
with atomic telemetry. This crate contains the workspace's only
`unsafe` code: one audited delegating `Allocator` impl with its
safety argument at the impl; everything else forbids `unsafe`.

### `rusty` (facade)

Optional umbrella re-exports. `default = []` pulls nothing; each
feature enables the crate it names plus the sub-features that name
implies (`runtime` enables the Tokio adapter, `interop-arrow` /
`interop-rkyv` the interop backends). `full` enables everything
except the mistral.rs tree (`ai-local-mistralrs` separately).

### Example guest: `examples/plugins/wordcount-wasm`

A `no_std` WebAssembly component implementing the `tool-plugin`
world (counts words/lines/bytes). Being `no_std` means the built
component imports only the bounded host-log interface, so it loads
under the sandbox's default zero-WASI policy — proven by an
end-to-end test in `crates/rusty-sandbox/tests/wordcount_guest.rs`
(build the guest, then run that ignored test with
`RUSTY_WORDCOUNT_WASM` set; CI does exactly this). It is a standalone
workspace excluded from the host build, with its own `Cargo.lock`.

### Testing & hardening infrastructure (Phase 5)

- `tests/workspace-suite` (`rusty-workspace-suite`, never
  published) holds the cross-crate verification that does not
  belong in any single library crate: end-to-end AI-router →
  sandboxed-tool tests, `trybuild` compile-fail proofs that
  `Untrusted<T>`/`SecretString` cannot be dereferenced or
  serialized, `proptest` invariants (capability parsing, safe
  paths, redaction, frame round-trip/bit-flip detection,
  histogram monotonicity), multi-threaded stress tests (shutdown
  wakeups, allocator budget under contention, benign/hostile
  sandbox isolation), and criterion/gungraun benchmark harnesses.
  It runs as part of `cargo test --workspace`.
- `fuzz/` is a standalone cargo-fuzz package (nightly +
  sanitizers, excluded from the host workspace) with four
  targets: interop framing, validated rkyv IPC, structured-JSON
  extraction, and the core-module sandbox, plus seed corpora.
- `.github/workflows/hardening.yml` runs Miri (core + perf), the
  wordcount end-to-end test, and 60-second fuzz smoke runs
  weekly. Like the main CI workflow, it has not run on GitHub
  yet.
- Benchmark harnesses exist but **no baselines are committed**:
  numbers are only publishable under
  [docs/benchmarks/METHODOLOGY.md](docs/benchmarks/METHODOLOGY.md)
  on named hardware (`scripts/run-benchmarks.sh` records the
  metadata).

## Usage

```rust
use rusty_core::{
    CapabilityDescriptor, CapabilityId, CapabilityNegotiator, CapabilitySet,
    Requirement,
};

fn main() -> rusty_core::Result<()> {
    let streaming = CapabilityId::parse("ai.inference.streaming")?;

    let mut local = CapabilitySet::new();
    local.insert(CapabilityDescriptor::available(streaming.clone()));

    let plan = CapabilityNegotiator::plan(
        vec![("local".to_owned(), local, ())],
        &[Requirement::Required {
            id: streaming,
            allow_degraded: false,
        }],
    )?;
    assert_eq!(
        plan.primary().map(|c| c.provider_name.as_str()),
        Some("local")
    );
    Ok(())
}
```

(This example is also a doctest in `rusty-core`, so it is compiled and
run by `cargo test`.)

## Features

| Crate | Feature | Default | Effect |
| --- | --- | --- | --- |
| `rusty-core` | `std` | yes | `lifecycle` shutdown primitives and error source chaining. Disable for `no_std` + `alloc`. |
| `rusty-core` | `serde` | no | `Serialize`/`Deserialize` for capability, error-kind, retryability, and taint-source types. Deserialization re-validates all invariants. |
| `rusty-core` | `tracing` | no | Emits a `tracing::warn!` when an untrusted payload is released without validation. |
| `rusty-sandbox` | `wasi-p2` | no | Enables the null-context WASI Preview 2 grant. |
| `rusty-sandbox` | `tracing` | no | Logs captured guest-log level/length (never guest message content). |
| `rusty-ai` | `sandboxed-tools` | no | Sandboxed tool execution bridge over `rusty-sandbox`. |
| `rusty-ai` | `tracing` | no | Logs provider attempt failures (kind and retryability, not error text). |
| `rusty-ai-cloud` | `tracing` | no | Provider attempt diagnostics (never keys or bodies). |
| `rusty-ai-local` | `mistralrs` | no | In-process mistral.rs inference adapter; large dependency tree. |
| `rusty-runtime` | `tokio` | yes | Tokio adapter (multi-thread and current-thread). |
| `rusty-runtime` | `smol` | no | Lightweight smol executor adapter. |
| `rusty-interop` | `rkyv-ipc` | no | Bytecheck-validated rkyv IPC helpers. |
| `rusty-interop` | `arrow` | no | Apache Arrow IPC stream encode/decode with quotas. |
| `rusty` | `core`/`runtime`/`runtime-smol`/`sandbox`/`sandbox-wasi-p2`/`ai`/`ai-sandboxed-tools`/`ai-cloud`/`ai-local`/`ai-local-mistralrs`/`interop`/`interop-arrow`/`interop-rkyv`/`perf` | no | Facade re-exports; each enables the named crate plus implied sub-features. |
| `rusty` | `full` | no | Everything except the mistral.rs tree. |

## Building and checking

Requires Rust **1.100.1** or newer (the declared MSRV; it is the
oldest toolchain this workspace is currently verified against).

```sh
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test -p rusty-core --no-default-features
cargo test -p rusty-sandbox --features wasi-p2
cargo test -p rusty-ai --features sandboxed-tools
cargo test -p rusty-interop --features rkyv-ipc,arrow
cargo test -p rusty-runtime --features tokio,smol
# Linux all-feature checks, excluding the optional ML adapter:
cargo test --workspace --exclude rusty-ai-local --exclude rusty --all-features
cargo clippy --workspace --exclude rusty-ai-local --exclude rusty --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --exclude rusty-ai-local --exclude rusty --all-features --no-deps
cargo deny check   # optional; requires cargo-deny
cargo run -p rusty-cli -- rusty doctor
# Cross-crate QA suite only (also included in the workspace run):
cargo test -p rusty-workspace-suite
# Benchmarks compile-check / smoke (no baselines committed):
cargo bench -p rusty-workspace-suite --bench criterion_suite -- --test
# Fuzz targets (standalone package; requires nightly + cargo-fuzz):
cargo +nightly fuzz run fuzz_interop_frame -- -max_total_time=60
# Miri UB audit of core + the bounded allocator (nightly):
cargo +nightly miri test -p rusty-core -p rusty-perf
# Example guest (standalone workspace):
cargo build --manifest-path examples/plugins/wordcount-wasm/Cargo.toml \
    --target wasm32-wasip2 --release
```

`Cargo.lock` is committed so workspace builds and CI resolve the exact
dependency versions that were verified; it has no effect on downstream
consumers of the libraries. `.cargo/config.toml` sets
`[registry] global-min-publish-age = "7 days"` (verified recognised by
cargo 1.100.1), so newly resolved dependency versions must have been
published for a week; see [ADR-0001](docs/decisions/ADR-0001-supply-chain-cooldown.md) for the urgent-fix override.

The checked-in `rust-toolchain.toml` pins Rust 1.100.1, the exact
toolchain used for workspace verification, and installs the
`rustfmt`, `clippy`, and `wasm32-wasip2` components required by the
documented checks. Nightly is used only for the optional Miri and
cargo-fuzz checks, never to build library crates.

## Security

See [SECURITY.md](SECURITY.md) for the invariants this workspace
maintains, known limitations, and how to report a vulnerability
privately.

## Roadmap

See [ROADMAP.md](ROADMAP.md). Phase 5 hardening infrastructure
(QA suite, fuzz targets, benchmark harnesses, Miri/fuzz CI) is in
place, and both Linux x86_64 and Windows x86_64 local builds/tests
(including the Wasmtime 48 zero-WASI guest E2E) are verified; next
candidates: first real CI run on GitHub (adding macOS coverage),
sustained fuzzing campaigns, committed benchmark baselines,
streaming completions, assistant tool-call history in the message
type, and the `getrusty-*` rename (release prep; names decided,
rename pending).

## References

Authoritative upstream specifications, repositories, and tooling
references are catalogued in [docs/REFERENCES.md](docs/REFERENCES.md).

## Author & Acknowledgments

- **Author & Orchestrator:** Anbu Saravanan
  ([@Alphalite07](https://github.com/Alphalite07))
- **Assistance:** Architected and orchestrated by Anbu Saravanan, with
  AI-assisted debugging, bug fixing, cross-platform verification, and
  documentation maintenance.

## Licence

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in this project by you shall be dual-licensed
as above, without any additional terms or conditions.
