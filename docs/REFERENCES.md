# References

Authoritative upstream specifications, documentation, and GitHub
repositories referenced by Rusty's implementation, supply-chain
policy, and Architecture Decision Records. Every link below was
live-verified (HTTP 200) on 2026-12-19.

## Rust Toolchain & Supply Chain

- **Cargo Configuration Reference (`[registry] global-min-publish-age`):**
  [doc.rust-lang.org/cargo/reference/config.html](https://doc.rust-lang.org/cargo/reference/config.html)
- **rustup — The Rust toolchain installer:**
  [rustup.rs](https://rustup.rs)
- **cargo-deny Documentation:**
  [embarkstudios.github.io/cargo-deny/](https://embarkstudios.github.io/cargo-deny/)
- **cargo-deny GitHub Repository:**
  [EmbarkStudios/cargo-deny](https://github.com/EmbarkStudios/cargo-deny)
- **RustSec Advisory Database:**
  [rustsec/advisory-db](https://github.com/rustsec/advisory-db)
- **crates.io Package Index:**
  [rust-lang/crates.io-index](https://github.com/rust-lang/crates.io-index)

## WebAssembly Sandboxing (`getrusty-sandbox` & `wit/`)

- **Wasmtime Runtime (48 LTS):**
  [bytecodealliance/wasmtime](https://github.com/bytecodealliance/wasmtime)
- **WebAssembly Component Model Documentation:**
  [component-model.bytecodealliance.org](https://component-model.bytecodealliance.org/)
- **WIT (Wasm Interface Types) Design & Specification:**
  [component-model.bytecodealliance.org/design/wit.html](https://component-model.bytecodealliance.org/design/wit.html)

## Async Runtimes (`getrusty-runtime`)

- **Tokio Async Runtime:**
  [tokio-rs/tokio](https://github.com/tokio-rs/tokio)
- **smol Async Runtime:**
  [smol-rs/smol](https://github.com/smol-rs/smol)

## Interoperability & Serialization (`getrusty-interop`)

- **Apache Arrow Columnar & IPC Format Specification:**
  [arrow.apache.org/docs/format/Columnar.html](https://arrow.apache.org/docs/format/Columnar.html)
- **Apache Arrow Rust Implementation (`arrow-rs`):**
  [apache/arrow-rs](https://github.com/apache/arrow-rs)
- **rkyv & bytecheck Zero-Copy Deserialization:**
  [rkyv/rkyv](https://github.com/rkyv/rkyv)

## Secrets & Constant-Time Primitives (`getrusty-core`)

- **subtle (Constant-Time Traits & Operations):**
  [dalek-cryptography/subtle](https://github.com/dalek-cryptography/subtle)
- **zeroize (Memory Zeroization Utilities):**
  [RustCrypto/utils](https://github.com/RustCrypto/utils)

## Local Inference (`getrusty-ai-local`)

- **mistral.rs Local Inference Engine:**
  [EricLBuehler/mistral.rs](https://github.com/EricLBuehler/mistral.rs)

## Verification, Fuzzing & Benchmarking (`tests/workspace-suite` & `fuzz/`)

- **Criterion.rs Statistical Benchmarking:**
  [criterion-rs/criterion.rs](https://github.com/criterion-rs/criterion.rs)
- **Gungraun Deterministic Valgrind Benchmarking:**
  [gungraun/gungraun](https://github.com/gungraun/gungraun)
- **Miri Undefined-Behavior Interpreter:**
  [rust-lang/miri](https://github.com/rust-lang/miri)
- **cargo-fuzz (libFuzzer Integration for Rust):**
  [rust-fuzz/cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz)
- **proptest Property-Based Testing:**
  [proptest-rs/proptest](https://github.com/proptest-rs/proptest)
- **trybuild Compile-Fail UI Testing:**
  [dtolnay/trybuild](https://github.com/dtolnay/trybuild)

## Governance & Documentation Standards

- **Keep a Changelog 1.1.0:**
  [keepachangelog.com/en/1.1.0/](https://keepachangelog.com/en/1.1.0/)
- **Contributor Covenant 2.1:**
  [contributor-covenant.org/version/2/1/code_of_conduct/](https://www.contributor-covenant.org/version/2/1/code_of_conduct/)
