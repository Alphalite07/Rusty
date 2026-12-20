# Changelog

All notable changes to Rusty are recorded here, following
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versions are alpha and unpublished; entries describe the
workspace state, not crates.io releases.

## [Unreleased]

## [0.1.0-alpha.1] - 2026-12-20

Initial public alpha pre-release on GitHub
([Alphalite07/Rusty](https://github.com/Alphalite07/Rusty)). Crates are
not yet published to crates.io (`publish = false` pending the decided
`getrusty-*` release-prep rename).

### Added

- Core crates: `rusty-core` (`no_std + alloc` capability negotiation,
  structured errors, redacted zeroizing secrets, `Untrusted`/`Validated`
  taint types, cooperative shutdown), `rusty-sandbox` (Wasmtime 48 LTS
  zero-WASI Component Model host + `CoreModuleSandbox`), `rusty-ai`
  (capability router, taint-enforced structured JSON, SHA-256
  cassettes, optional `sandboxed-tools`), `rusty-ai-cloud` (hardened
  OpenAI-compatible & Anthropic HTTP adapters), `rusty-ai-local`
  (heuristic hardware probing, SHA-256-pinned `VerifiedModelStore`,
  opt-in `mistralrs` adapter), and `rusty-cli` (`cargo-rusty`
  `doctor`/`audit`/`eval`), plus the `no_std` `wordcount-wasm` guest.
- Windows x86_64 verification pass (rustc/cargo 1.100.1): fixed
  Windows-only `clippy::needless_bool` in `rusty-cli`'s PATH
  helper and `rusty-cli` audit test stubbing so Windows builds,
  clippy `-D warnings`, unit/property/compile-fail/concurrency
  tests, and the `wordcount-wasm` zero-WASI E2E tests all pass.
- Verified upstream reference catalogue ([docs/REFERENCES.md](docs/REFERENCES.md)).
- Publishable crate-name family decided: `getrusty` /
  `getrusty-*` (checked available on crates.io 2026-12-19, not a
  reservation). Crates remain `rusty-*` + `publish = false`; the
  rename is release prep before any 0.1.0 publish. Project name
  stays Rusty.
- Phase 5 hardening infrastructure: `tests/workspace-suite`
  (`rusty-workspace-suite`, `publish = false`) with end-to-end
  AI-router/sandboxed-tool tests, `trybuild` compile-fail proofs
  for the taint/secret boundaries, `proptest` invariant tests,
  and multi-threaded concurrency stress tests; standalone
  `fuzz/` cargo-fuzz package (framing, rkyv IPC, structured
  JSON, core-module sandbox) with seed corpora; criterion and
  gungraun benchmark harnesses plus `scripts/run-benchmarks.sh`;
  weekly `.github/workflows/hardening.yml` (Miri, wordcount E2E,
  fuzz smoke). No benchmark baselines committed and no stability
  declared: the workspace remains `0.1.0-alpha.1`.
- `rusty-runtime`: executor trait, zero-dependency `block_on`
  bridge, biased shutdown racing, Tokio and smol adapters.
- `rusty-interop`: bounded CRC32-checksummed framing, opt-in
  bytecheck-validated rkyv IPC, opt-in Apache Arrow IPC with
  quotas.
- `rusty-perf`: zero-allocation latency histogram and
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
  builds in `rusty-sandbox` (`WasiGrant::MinimalNullContext`) and
  `rusty-core` (`lifecycle`).
- Outdated `structure.txt` replaced with the current Rusty workspace
  map.
