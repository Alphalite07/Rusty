# Contributing to Rusty

Rusty is alpha software. Contributions are welcome; the bar is
that everything claimed is verified. If a check was not run, say
so — never claim a test, platform, or protection that does not
exist.

## Prerequisites

- Rust 1.100.1 (declared MSRV, Edition 2024).
- Optional: `wasm32-wasip2` target for the example guest.
- Optional: `cargo-deny` for the supply-chain gate.
- Optional: nightly toolchain for Miri/fuzzing; `cargo-fuzz` for
  the standalone `fuzz/` package; valgrind + `gungraun-runner`
  for the deterministic benchmarks.

## Gates (mirroring CI)

CI (`.github/workflows/ci.yml`) runs formatting, a scoped feature
matrix, clippy with pedantic lints as errors, the test suite
(default and, on Linux, all features), rustdoc with warnings as
errors, the wordcount-guest build/end-to-end test, and
`cargo deny check`. Locally:

```sh
cargo fmt --all -- --check
cargo test --workspace --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps
cargo deny check
cargo run -p getrusty-cli -- audit --strict
```

The feature matrix is deliberately scoped, not a blind powerset:
supported combinations are listed in CI and each must stay
warning-free. New features need a matrix entry.

Cross-crate verification lives in `tests/workspace-suite`
(end-to-end, compile-fail, property, and concurrency tests plus
benchmark harnesses) and runs with the workspace test suite. The
`trybuild` `.stderr` snapshots are rustc-version-sensitive:
regenerate with
`TRYBUILD=overwrite cargo test -p getrusty-workspace-suite --test compile_fail`
and re-read them to confirm each case still fails for the
intended reason. Fuzz targets live in the standalone `fuzz/`
package (nightly + `cargo-fuzz`); the weekly hardening workflow
(`.github/workflows/hardening.yml`) runs Miri, the wordcount
end-to-end test, and 60-second fuzz smoke runs.

Note: CI targets Linux, macOS, and Windows; local verification
covers Linux x86_64 and Windows x86_64, while macOS and GitHub
Actions CI runs are still pending. Do not claim untested platforms
work until verified.

## Rules that are not negotiable

- **No fake metadata.** No guessed repository URLs or
  contact addresses ([ADR-0006](docs/decisions/ADR-0006-no-fake-metadata.md)).
  Library and CLI packages use the `getrusty-*` family; test,
  fuzz, and benchmark-only packages stay `publish = false`.
- **Unsafe policy.** `unsafe` is forbidden in workspace crates.
  The single exception is the audited delegating `Allocator`
  impl in `getrusty-perf` (scoped allow, documented safety
  argument); the example guest's wit-bindgen shims are the other
  documented exception. New `unsafe` needs the same treatment:
  confined, justified, and reviewed.
- **Untrusted stays untrusted.** AI/plugin/foreign payloads move
  through `Untrusted<T>` to `Validated<T>` only via explicit
  validators ([ADR-0003](docs/decisions/ADR-0003-taint-types.md)).
- **Supply chain.** New dependencies must pass `cargo-deny`
  (licence allowlist contains only licences actually present;
  bans include `async-std`, `rkyv < 0.8.17`, `llama-cpp-2`).
  Advisory ignores require written justification and a revisit
  trigger in `deny.toml` — the eight accepted `zip` ignores for
  the opt-in mistral.rs tree are the model, and they must be
  removed on the next mistralrs/candle upgrade. The 7-day
  publish-age cooldown
  ([ADR-0001](docs/decisions/ADR-0001-supply-chain-cooldown.md))
  applies to updates; overriding it for an urgent fix must be
  recorded in the PR description.
- **Docs honesty.** Limitations are documented, not marketed
  away. Benchmark numbers require the protocol in
  [docs/benchmarks/METHODOLOGY.md](docs/benchmarks/METHODOLOGY.md).

## Licence

Contributions are dual-licensed under MIT OR Apache-2.0, as in
the crate manifests, unless explicitly stated otherwise.
