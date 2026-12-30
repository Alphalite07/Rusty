# Roadmap

Status: **alpha `0.1.0-alpha.1`**, verified locally on Linux
x86_64 and Windows x86_64 with Rust 1.100.1. CI targets
Linux/macOS/Windows but has not run on GitHub yet. Nothing is
published; every crate is `publish = false` pending the
`getrusty-*` release-prep rename (below).

**Crate naming (decided 2026-12-19):** the publishable family is
**`getrusty`** — `getrusty`, `getrusty-core`, `getrusty-sandbox`,
`getrusty-ai`, `getrusty-ai-cloud`, `getrusty-ai-local`,
`getrusty-cli`, `getrusty-runtime`, `getrusty-interop`,
`getrusty-perf` — checked available on crates.io as a full
family that day (5 of 10 `rusty-*` names are taken; availability
is not a reservation). Crates keep their `rusty-*` names for
now; renaming to `getrusty-*` is release-prep work before any
0.1.0 publish. The project/GitHub repository name stays Rusty.

## Done

- **Phase 1 — foundation**: `rusty-core` capability negotiation,
  structured errors, redacted secrets, taint types, shutdown
  primitives; `no_std + alloc` compatible.
- **Phase 2 — governance**: CI workflow, `cargo-deny` policy,
  SECURITY.md, licence files, committed lockfile.
- **Phase 3A — sandbox**: Wasmtime 48 LTS zero-WASI component
  host with per-invocation quotas.
- **Phase 3B — AI**: capability router, taint-enforced structured
  outputs, cassettes, sandboxed tools; cloud providers
  (OpenAI-compatible, Anthropic); local hardware probing, verified
  model store, opt-in mistral.rs adapter.
- **Phase 3C — CLI and guest**: `cargo-rusty` doctor/audit/eval;
  `no_std` wordcount guest proven end-to-end under zero-WASI.
- **Phase 4 — runtime/interop/perf/docs**: Tokio/smol adapters and
  sync/async bridges; bounded framing, validated rkyv IPC, Arrow
  IPC; latency histogram and bounded allocator; opt-in facade;
  architecture/limitations/getting-started docs, ADRs, governance
  documents; verified dependency publish-age cooldown.

- **Phase 5 — hardening infrastructure**: `tests/workspace-suite`
  cross-crate QA crate (end-to-end AI/sandbox tests, `trybuild`
  compile-fail security proofs, `proptest` invariants,
  concurrency stress tests), standalone `fuzz/` cargo-fuzz
  package with four targets and seed corpora, criterion +
  gungraun benchmark harnesses with a metadata-recording script,
  and a weekly Miri/E2E/fuzz-smoke hardening workflow. Still
  alpha: this is infrastructure plus smoke-level execution, not
  a stability declaration.
- **AI conversation hardening**: assistant tool-call history is
  validated and encoded in both cloud provider formats;
  runtime-agnostic streaming uses bounded SSE parsing, tainted text
  deltas, usage/finish metadata, cancellation, and cassette replay.
  Loopback HTTP tests exercise a complete tool-call -> Wasmtime
  wordcount -> follow-up -> validated-answer cycle.
- **Anthropic structured output**: opt-in native JSON-schema output
  is available for configured models. Strict grammar-required
  requests remain rejected because that separate capability is not
  advertised.

## Next

- First real CI run on GitHub (both workflows); verify macOS and
  fix anything CI surfaces.
- Sustained fuzzing campaigns with grown corpora (the weekly
  60-second smoke runs only catch harness breakage and shallow
  crashes); Arrow/cassette fuzz targets; Loom/Shuttle for
  shutdown/allocator concurrency; coverage gates.
- Committed benchmark baselines on named hardware per
  [docs/benchmarks/METHODOLOGY.md](docs/benchmarks/METHODOLOGY.md).
  A Windows smoke report is recorded, but is not a baseline because
  it ran on a dirty worktree and shared hardware.
- Live-provider integration tests against real cloud endpoints.
- Real-model end-to-end test for the mistral.rs adapter;
  remove the accepted `zip` advisory ignores when
  candle/mistral.rs allow it.
- `getrusty-*` crate rename and crates.io release process (names
  decided; rename is release prep).

## Explicit non-goals

Another HTTP framework, async runtime, GUI toolkit, or tensor
engine. Language bindings are consumers of the interop data
plane, not something this workspace reimplements.
