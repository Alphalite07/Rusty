# wordcount-wasm — example Rusty tool plugin

A minimal guest component for the `tool-plugin` world defined in
[`wit/rusty-plugin.wit`](../../../wit/rusty-plugin.wit). It counts
words, lines, and UTF-8 bytes in a text payload:

- Input: `{"text": "..."}` — exactly one field, no additional
  properties, at most 256 KiB of UTF-8 text.
- Output: `{"words": N, "lines": N, "bytes": N}` as
  `application/json`. Words are separated by Unicode whitespace;
  lines follow Rust `str::lines` semantics (empty text has 0 lines,
  a trailing newline does not add an empty line).
- The only logging is the invocation `correlation_id` via the
  host's bounded `host-log` import. Payload text is never logged.

## Why `no_std`?

A `std` guest built for `wasm32-wasip2` imports a broad set of
`wasi:*` interfaces (clocks, random, stdio, …) even when the plugin
logic uses none of them, and `getrusty-sandbox`'s default policy
rejects any import other than `rusty:sandbox/host-log`. This guest
is therefore `no_std` + `alloc` (with `dlmalloc` as the global
allocator), so the built component imports **only**
`rusty:sandbox/host-log@0.1.0` and loads under
`SandboxPolicy::default()` with `WasiGrant::None` — the host does
not need the `wasi-p2` feature for this example.

Two consequences of `no_std` on `wasm32-wasip2` are handled in
`src/lib.rs`, each in a small module with a scoped
`#[allow(unsafe_code)]` (the crate is otherwise
`#![deny(unsafe_code)]`; `forbid` is impossible because
wit-bindgen's generated ABI shims are `unsafe` by construction):

- `cabi_realloc`: on `wasip2`, wit-bindgen expects libc to provide
  the canonical-ABI realloc export; a `no_std` guest provides its
  own, backed by the global allocator.
- `memcmp`/`memcpy`/`memmove`/`memset`/`memchr`: likewise normally
  supplied by libc; provided here as plain byte loops.

## Build

```sh
rustup target add wasm32-wasip2
cargo build --manifest-path examples/plugins/wordcount-wasm/Cargo.toml \
    --target wasm32-wasip2 --release
```

The component lands at
`examples/plugins/wordcount-wasm/target/wasm32-wasip2/release/wordcount_wasm.wasm`
(~53 KiB at the time of writing). This crate is a standalone
workspace (excluded from the root workspace) with its own
`Cargo.lock` for reproducibility.

## Load it from the host

```rust
use getrusty_sandbox::{SandboxEngine, SandboxPolicy};

let engine = SandboxEngine::new()?;
let wasm = std::fs::read("wordcount_wasm.wasm")?;
// Default policy: zero WASI. No `wasi-p2` feature required.
let plugin = engine.load_tool_plugin("wordcount", &wasm, SandboxPolicy::default())?;
let report = plugin.invoke("corr-1", r#"{"text":"hello world"}"#)?;
```

Verified end-to-end against `getrusty-sandbox` (Wasmtime 48): the
component loads under the default zero-WASI policy, `describe`
reports `wordcount`, a two-line seven-word input returns
`{"words":7,"lines":2,"bytes":38}`, and malformed inputs (unknown
fields, wrong types, non-JSON, oversize text) are rejected as
`InvalidInput` errors.
