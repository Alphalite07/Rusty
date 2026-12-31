# ADR-0007: Wasmtime 48 LTS with zero-WASI default

## Context

Plugins and AI agent tools need isolation with explicit,
minimal authority. Giving guests ambient WASI (filesystem,
sockets, clocks, random, environment) by default would defeat
the capability model; a hand-rolled sandbox would be worse than
a maintained engine.

## Decision

`getrusty-sandbox` builds on Wasmtime 48 LTS (Component Model). The
default `tool-plugin` WIT world imports only a bounded host-log
channel; any component declaring another import is rejected at
load, before guest code runs. Each invocation uses a fresh store
under fuel, memory, table, epoch wall-clock, log-flood, and
payload quotas, and guest output returns as `Untrusted<T>`. The
opt-in `wasi-p2` feature grants a null WASI context (no env,
arguments, preopens, or network); host clocks and RNG remain
reachable under that grant and this is documented wherever the
feature is described.

## Consequences

- Guests must be written to the WIT world; arbitrary WASI
  programs do not run by default. The `no_std` wordcount guest
  proves the intended shape end-to-end.
- Quotas are per invocation; aggregate limits belong to the
  embedding application. Epoch timeouts have tick resolution;
  fuel is the deterministic bound.
- Wasmtime is a large dependency with its own `unsafe` internals;
  it is confined to the sandbox crate (and the opt-in
  sandboxed-tools bridge), and its advisories are gated by
  `cargo-deny`.

## References

- [Wasmtime](https://github.com/bytecodealliance/wasmtime)
- [WebAssembly Component Model](https://component-model.bytecodealliance.org/)
- [WIT Specification](https://component-model.bytecodealliance.org/design/wit.html)
