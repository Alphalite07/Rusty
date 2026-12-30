# Known limitations

Honest status per area: **implemented**, **partial**, or **not
yet**. Nothing here is "solved" in an absolute sense; alpha means
the API and these trade-offs will change.

## Implemented (with stated caveats)

- **Capability negotiation** with deterministic ranking/fallback
  and rejection diagnostics. The router trusts providers to
  advertise capabilities honestly; it verifies response provider
  identity but cannot authenticate a provider.
- **Zero-WASI sandboxing by default** on Wasmtime 48 LTS, with
  per-invocation quotas. Aggregate/per-tenant quotas are the
  embedding application's job. The opt-in `wasi-p2` null context
  still exposes host clocks and RNG.
- **Taint-enforced AI outputs** and record/replay cassettes.
  Cassettes contain raw model output and are sensitive by
  construction.
- **Multi-turn assistant tool history** with call/result correlation,
  plus runtime-agnostic streaming in `rusty-ai`; cloud SSE frames are
  size-capped and provider deltas remain `Untrusted<String>`.
- **Anthropic structured JSON output** through its native schema
  format, explicitly opt-in per configured model. Strict
  grammar-required requests remain rejected because grammar is a
  separately negotiated capability.
- **Cloud provider hardening** (HTTPS/loopback rules, redirect and
  proxy disabling, body caps, secret scrubbing). DNS rebinding of
  an operator-configured hostname is not defended against.
- **Verified model store** (root confinement, SHA-256 pinning,
  header sanity checks). Header checks are not full format
  validation; a residual TOCTOU window exists between hashing and
  an engine opening the file.
- **Runtime adapters** for Tokio and smol. The executor trait is
  intentionally small (no task handles/timers/I/O abstraction);
  Tokio current-thread and smol detached tasks only progress
  while their executor is driven, as documented in the crate.
- **Interop framing** with size limits and CRC32 corruption
  detection. CRC32 is not authentication: anyone can forge a
  frame. Authenticity needs a MAC/signature layer above framing.
- **Validated rkyv IPC** (`bytecheck` mandatory, `>= 0.8.17`
  pinned). Semantic validation of the deserialized value remains
  the caller's job; hence the `Untrusted` wrapper.
- **Arrow IPC quotas** (stream/batch/column/row/cell). Row/cell
  caps are checked as batches materialise, so transient decode
  memory is bounded by the stream byte cap, not the row cap.
- **Bounded allocator** with hard live-byte ceiling and telemetry.
  Accounting is by requested layout size, not usable size.
  Infallible allocation paths abort on budget exhaustion, as with
  any failing allocator; prefer fallible APIs.

## Partial

- **Local inference**: the mistral.rs adapter compiles and is
  tested at the adapter boundary, but no real-model end-to-end run
  is part of the test suite. GPU detection is heuristic and
  advertised as degraded.
- **Supply chain**: `cargo-deny` gates licences/advisories/bans
  and a 7-day publish-age cooldown is configured, but the opt-in
  mistral.rs tree currently carries eight accepted `zip`
  advisories and one accepted `html2text` advisory with no
  upstream update path (see `deny.toml` and `SECURITY.md`). These
  are disclosed residual risks, not fixes. The cooldown also
  delays urgent security fixes during updates unless deliberately
  overridden.
- **Platform coverage**: verified locally on Windows x86_64,
  including the Wasmtime 48 zero-WASI guest E2E, Miri for
  `rusty-core`/`rusty-perf`, and compile-fail/property/concurrency
  suites. The fuzz binaries compile but cannot start on this host
  because a runtime DLL is missing. Linux and macOS have not been
  verified locally, and CI has not run on GitHub yet.
- **CLI audit** is a line-oriented configuration scan, not a full
  TOML/policy evaluation; `cargo deny check` remains authoritative.

## Not yet

- Live-provider integration tests (cloud adapters are tested
  against recorded/mocked shapes, not real endpoints).
- Sustained fuzzing campaigns (four cargo-fuzz targets and seed
  corpora exist, with weekly 60-second smoke runs in the
  hardening workflow; the Windows local launch attempt is blocked
  by a missing runtime DLL. The smoke run catches harness breakage
  and shallow crashes, not deep bugs. Loom/Shuttle concurrency
  testing (multi-threaded stress tests exist; exhaustive
  interleaving exploration does not), coverage gates, and
  quiet-system benchmark baselines remain open (a Windows smoke
  report is recorded, not a baseline; see
  [benchmarks/METHODOLOGY.md](benchmarks/METHODOLOGY.md)). Miri
  passes locally for `rusty-core` and `rusty-perf`, and also runs
  in the weekly hardening workflow; neither workflow has run on
  GitHub yet.
- The `getrusty-*` crate rename (publishable names decided
  2026-12-19 and checked available as a family; rename is
  release prep); every crate is still `rusty-*` and
  `publish = false`.
- Language bindings (PyO3/UniFFI/Diplomat/NAPI-RS/cxx) — interop
  provides the data plane, not bindings.
