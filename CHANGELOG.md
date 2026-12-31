# Changelog

All notable changes to Rusty are recorded here, following
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
The 0.1.0 release packages use the `getrusty-*` family. Test,
fuzz, guest, and benchmark-only packages remain unpublished.

## [0.1.0] - 2026-12-31

- Promoted the workspace package family and public API to stable
  `0.1.0` after post-rename hardening.
- Renamed publishable crates to `getrusty`, `getrusty-core`,
  `getrusty-sandbox`, `getrusty-ai`, `getrusty-ai-cloud`,
  `getrusty-ai-local`, `getrusty-cli`, `getrusty-runtime`,
  `getrusty-interop`, and `getrusty-perf`.
- Added credential-gated live cloud smoke tests and a bounded SSE
  fuzz target.

## [Unreleased]

- Added validated multi-turn assistant tool-call history, provider-neutral
  streaming updates, bounded SSE handling for both cloud adapters, and
  cancellation-aware cassette replay.
- Added an opt-in Anthropic native JSON-schema output mode while retaining
  explicit rejection of strict grammar-required requests.
- Added a loopback HTTP -> Wasmtime wordcount -> follow-up completion
  integration test; removed the unused root `structure.txt` map.
- Before crates.io publication, resolve final namespace clearance
  and account ownership.
  The checked names are not a reservation, and no `cargo publish`
  command should run until that clearance is confirmed.
- Keep the workspace at `0.1.0`: Miri passed locally on
  Windows for `getrusty-core` (31 unit tests + 1 doctest) and
  `getrusty-perf` (12 unit tests), but all four cargo-fuzz targets
  exited with `STATUS_DLL_NOT_FOUND` (`0xc0000135`) after building.
  The Criterion report is a Windows smoke run on a dirty worktree,
  not a quiet-hardware baseline; Gungraun was not run because this
  host is not Linux and Valgrind is unavailable. macOS/Linux CI has
  not run; the CI feature matrix does not exercise every feature
  combination on every OS. Loopback provider tests and the
  multi-turn Wasmtime E2E pass, but live-provider calls remain
  unverified. Re-run the blocked checks and close these gaps before
  calling this a release candidate.

## [0.1.0] - 2026-12-20

Initial public alpha pre-release on GitHub
([Alphalite07/Rusty](https://github.com/Alphalite07/Rusty)). Crates are
not yet published to crates.io. The library and CLI package family
has since been renamed to `getrusty-*`; test, fuzz, guest, and
benchmark-only packages remain unpublished.

### Added

- Core crates: `getrusty-core` (`no_std + alloc` capability negotiation,
  structured errors, redacted zeroizing secrets, `Untrusted`/`Validated`
  taint types, cooperative shutdown), `getrusty-sandbox` (Wasmtime 48 LTS
  zero-WASI Component Model host + `CoreModuleSandbox`), `getrusty-ai`
  (capability router, taint-enforced structured JSON, SHA-256
  cassettes, optional `sandboxed-tools`), `getrusty-ai-cloud` (hardened
  OpenAI-compatible & Anthropic HTTP adapters), `getrusty-ai-local`
  (heuristic hardware probing, SHA-256-pinned `VerifiedModelStore`,
  opt-in `mistralrs` adapter), and `getrusty-cli` (`cargo-getrusty`
  `doctor`/`audit`/`eval`), plus the `no_std` `wordcount-wasm` guest.
- Windows x86_64 verification pass (rustc/cargo 1.100.1): fixed
  Windows-only `clippy::needless_bool` in `getrusty-cli`'s PATH
  helper and `getrusty-cli` audit test stubbing so Windows builds,
  clippy `-D warnings`, unit/property/compile-fail/concurrency
  tests, and the `wordcount-wasm` zero-WASI E2E tests all pass.
- Verified upstream reference catalogue ([docs/REFERENCES.md](docs/REFERENCES.md)).
- Publishable crate-name family: `getrusty` / `getrusty-*`
  (checked available on crates.io 2026-12-19, not a reservation).
  The package rename is complete; project name remains Rusty.
- Phase 5 hardening infrastructure: `tests/workspace-suite`
  (`getrusty-workspace-suite`, `publish = false`) with end-to-end
  AI-router/sandboxed-tool tests, `trybuild` compile-fail proofs
  for the taint/secret boundaries, `proptest` invariant tests,
  and multi-threaded concurrency stress tests; standalone
  `fuzz/` cargo-fuzz package (framing, rkyv IPC, structured
  JSON, core-module sandbox) with seed corpora; criterion and
  gungraun benchmark harnesses plus `scripts/run-benchmarks.sh`;
  weekly `.github/workflows/hardening.yml` (Miri, wordcount E2E,
  fuzz smoke). No benchmark baselines committed and no stability
  declared: the workspace remains `0.1.0`.
- `getrusty-runtime`: executor trait, zero-dependency `block_on`
  bridge, biased shutdown racing, Tokio and smol adapters.
- `getrusty-interop`: bounded CRC32-checksummed framing, opt-in
  bytecheck-validated rkyv IPC, opt-in Apache Arrow IPC with
  quotas.
- `getrusty-perf`: zero-allocation latency histogram and
  `BoundedAllocator` (the workspace's only `unsafe` code: one
  audited delegating `Allocator` impl).
- `rusty` facade crate with honest opt-in features (`full`
  excludes the mistral.rs tree) and a compiled getting-started
  example.
- Documentation pack: ARCHITECTURE.md, docs/limitations.md,
  docs/getting-started.md, benchmark methodology, ADR-0001..0007,
  CONTRIBUTING.md, CODE_OF_CONDUCT.md, ROADMAP.md.
- Verified `[registry] global-min-publish-age = "7 days"`
  dependency cooldown in `.cargo/config.toml`; `cargo rusty
  audit` now checks for the real key and calls out the
  unrecognised `min-publish-age` spelling.
- Workspace `cargo` lint `unused_dependencies = "warn"`
  (verified on cargo 1.100.1).

### Fixed

- Broken rustdoc intra-doc links under default / `--no-default-features`
  builds in `getrusty-sandbox` (`WasiGrant::MinimalNullContext`) and
  `getrusty-core` (`lifecycle`).
- Removed the obsolete root `structure.txt`; the workspace map is
  maintained in `README.md`.
