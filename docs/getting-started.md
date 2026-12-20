# Getting started

## Prerequisites

- Rust **1.100.1** or newer (the declared MSRV, Edition 2024).
- Optional: the `wasm32-wasip2` target for the example guest
  (`rustup target add wasm32-wasip2`).
- Optional: `cargo-deny` for the supply-chain gate
  (`cargo install cargo-deny`).

Nothing is published to crates.io yet; work from a checkout of
this repository. Every crate is `publish = false` pending the
decided `getrusty-*` release-prep rename (see
[ADR-0006](decisions/ADR-0006-no-fake-metadata.md)).

## First run

```sh
cargo test --workspace
cargo run -p rusty-cli -- rusty doctor
cargo run -p rusty-cli -- rusty audit --strict
```

`doctor` reports toolchain/hardware state; `audit --strict`
verifies the workspace's supply-chain configuration and exits
non-zero on any warning.

## Capability-outcome AI with taint-enforced output

The snippet below is compiled and run as
`crates/rusty/examples/getting_started.rs`; keep the two in sync.
It uses the facade crate with the `ai` and `runtime` features and
replays a recorded cassette, so it needs no API key or network:

```sh
cargo run -p rusty --features ai,runtime --example getting_started
```

```rust
use std::sync::Arc;

use rusty::ai::cassette::fingerprint_request;
use rusty::ai::{
    CapabilityRouter, Cassette, CassetteEntry, CassetteProvider,
    CompletionRequest, FinishReason, Message, Role,
    extract_validated_json,
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct Verdict {
    safe: bool,
}

fn main() -> rusty::core::Result<()> {
    let request = CompletionRequest::new(vec![Message::text(
        Role::User,
        "Classify input",
    )]);

    // Record a deterministic offline response for exactly this
    // request, as a CI cassette would contain.
    let mut cassette = Cassette::new();
    cassette.insert(CassetteEntry {
        request_hash: fingerprint_request(&request)?,
        provider_id: "demo".to_string(),
        model_id: "offline-v1".to_string(),
        content: r#"{"safe": true}"#.to_string(),
        tool_calls: Vec::new(),
        usage: None,
        finish_reason: FinishReason::Stop,
    });

    let mut router = CapabilityRouter::new();
    router.register(Arc::new(CassetteProvider::new("ci-replay", cassette)?))?;

    // The router is executor-agnostic; drive it with the
    // zero-dependency bridge from rusty-runtime.
    let outcome = rusty::runtime::block_on(router.complete(&request))?;
    assert_eq!(outcome.selected_provider, "ci-replay");

    // Model text stays Untrusted until validated into a domain type.
    let validated = extract_validated_json::<Verdict>(outcome.response.content)?;
    assert!(validated.get().safe);
    println!("getting_started: verdict safe={}", validated.get().safe);
    Ok(())
}
```

## Example guest (zero-WASI sandbox)

```sh
cargo build --manifest-path examples/plugins/wordcount-wasm/Cargo.toml \
    --target wasm32-wasip2 --release
# POSIX shell (Linux / macOS):
RUSTY_WORDCOUNT_WASM="$PWD/examples/plugins/wordcount-wasm/target/wasm32-wasip2/release/wordcount_wasm.wasm" \
    cargo test -p rusty-sandbox --test wordcount_guest -- --ignored
```

On Windows PowerShell:

```powershell
$env:RUSTY_WORDCOUNT_WASM = "$PWD\examples\plugins\wordcount-wasm\target\wasm32-wasip2\release\wordcount_wasm.wasm"
cargo test -p rusty-sandbox --test wordcount_guest -- --ignored
```

The guest is a standalone workspace excluded from the host build.
Being `no_std`, the component imports only the bounded host-log
interface and loads under the sandbox's default zero-WASI policy.

## Where to go next

- [ARCHITECTURE.md](../ARCHITECTURE.md) — crate map and principles.
- [docs/limitations.md](limitations.md) — honest gaps.
- [SECURITY.md](../SECURITY.md) — invariants and reporting.
- [docs/decisions/](decisions/README.md) — why things are this way.
- [docs/REFERENCES.md](REFERENCES.md) — verified upstream specs and repos.
