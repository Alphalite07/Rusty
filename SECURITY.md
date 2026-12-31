# Security Policy

## Supported versions

Rusty is alpha software (`0.1.0-alpha.1`). No version is supported
for production use yet, and no security backports are made. Fixes
land on the main branch.

## Reporting a vulnerability

Do **not** open a public GitHub issue for a suspected security
vulnerability. Report it privately through
[GitHub Security Advisories](https://github.com/Alphalite07/Rusty/security/advisories/new)
so it can be assessed and fixed before disclosure.
Include reproduction steps, the affected crate and version, and the
target triple you tested on.

## Architectural security invariants

These are properties of the code as it exists today, not aspirations.
If you find a place where the code does not uphold one, that is a
security bug — please report it as above.

1. **Unsafe confined to one audited impl.** Every workspace crate
   enforces `#![forbid(unsafe_code)]` except `getrusty-perf`, which
   uses `#![deny(unsafe_code)]` with a scoped allow on exactly one
   item: the delegating `unsafe impl Allocator` for
   `BoundedAllocator`, whose safety argument is documented at the
   impl and which forwards pointers/layouts unmodified to the
   inner allocator. The example wordcount guest is the other
   documented exception: wit-bindgen's generated ABI shims make
   `forbid` impossible, so it uses crate-wide
   `#![deny(unsafe_code)]` with scoped allows only on the generated
   bindings and two small ABI-support modules. Dependencies
   (notably Wasmtime and, under its opt-in feature, mistral.rs)
   contain `unsafe` internally; the guarantee covers Rusty's code,
   and dependency advisories are gated by `cargo deny check` in
   CI.
2. **Untrusted output tainting.** AI completions, tool-call payloads,
   and sandboxed plugin outputs are returned wrapped in
   `getrusty_core::Untrusted<T>`, which omits `Deref`, `AsRef`, and
   `Serialize` and redacts its payload in `Debug`. Values reach
   privileged sinks only through an explicit validator producing
   `Validated<T>`. The two deliberate exceptions — cassette
   recording and re-tainting tool output inside the sandbox bridge —
   are documented at their call sites.
3. **Zero-ambient-authority sandboxing by default.** Plugins and AI
   agent tools run in Wasmtime 48 LTS component sandboxes whose WIT
   world imports only a bounded host-log channel. A component
   declaring any other import (filesystem, sockets, HTTP,
   environment, clocks, random) is rejected at load time. Each
   invocation runs in a fresh store under explicit fuel, memory,
   table, wall-clock (epoch), log-flood, and payload-size quotas.
   The opt-in `wasi-p2` feature grants a null WASI context (no env,
   arguments, preopens, or network); host clocks and RNG remain
   reachable under that grant, as documented in the crate.
4. **Secret redaction and zeroization.** Credentials are wrapped in
   `SecretString` / `SecretBytes`: zeroized on drop, `[REDACTED]` in
   `Debug`/`Display`, constant-time equality with respect to
   contents, and deliberately not serializable. Zeroization is
   best-effort — copies made by callers or the OS are outside the
   crate's control.
5. **Cloud endpoint and credential handling.** `getrusty-ai-cloud`
   requires HTTPS (plaintext only to an exact loopback host under an
   explicit opt-in), rejects URLs with userinfo/queries/fragments or
   non-canonical hosts, disables redirects and environment proxies,
   caps response bodies while streaming, and scrubs the configured
   API key out of upstream error text. Keys are `SecretString`s
   validated against header injection.
6. **Local model integrity.** `getrusty-ai-local`'s model store only
   verifies artifacts that resolve inside its root (symlinks
   included), are regular files, match a pinned SHA-256, and pass
   format-header sanity checks, with file-identity and size-change
   checks around the hashing pass.
7. **Interop trust boundaries.** Framing CRC32 is corruption
   detection, not authentication — forged frames with valid CRCs
   are accepted as `Untrusted` envelopes, and authenticity requires
   a MAC/signature layer above framing. rkyv IPC always runs
   `bytecheck` validation before deserialization and returns
   `Untrusted<T>`; Arrow IPC enforces stream/batch/column/row/cell
   quotas and likewise returns `Untrusted` batches.
8. **Supply-chain hygiene.** `deny.toml` gates licences (allowlist of
   permissive licences actually present in the graph), advisories,
   yanked crates, and unknown registries/git sources, and bans
   specific crates from the default graph (`async-std`,
   `rkyv < 0.8.17`, in-process `llama-cpp-2`). `Cargo.lock` is
   committed so CI resolves exactly the verified versions.
   `.cargo/config.toml` sets a verified 7-day
   `[registry] global-min-publish-age` cooldown for newly resolved
   versions ([ADR-0001](docs/decisions/ADR-0001-supply-chain-cooldown.md));
   it delays urgent fixes during updates unless deliberately
   overridden and recorded.

## Known limitations

- Sandbox quotas are per invocation; aggregate (for example
  per-tenant) limits are the embedding application's responsibility.
- The wall-clock timeout has epoch-tick resolution (50 ms), so
  sub-tick budgets are approximate. Fuel is the deterministic bound.
- `validate_safe_relative_path` is lexical only; it does not defend
  against symlink traversal under a caller-chosen base directory.
- Cassette files contain raw recorded model output. Treat them as
  potentially sensitive test artifacts; never record production
  traffic containing secrets into a committed cassette.
- The AI router trusts providers to advertise capabilities honestly
  and to keep secrets out of error messages; it verifies response
  provider identity and truncates recorded error summaries, but it
  cannot authenticate a provider.
- Cloud URL validation pins the *configured* host; it does not
  defend against DNS rebinding of an operator-configured hostname to
  a private address. Operators who need that must pin resolution at
  the network layer.
- Model-store verification has a residual time-of-check/time-of-use
  window between hashing and an engine opening the file; the SHA-256
  pin is the integrity guarantee, so engines should verify or the
  store directory should be writable only by trusted principals.
- Arrow row/cell quotas are checked as batches materialise, so
  transient decode memory is bounded by the stream byte cap, not
  the row cap; size `max_stream_bytes` accordingly. rkyv encode
  size is checked after serialization (transient allocation is not
  bounded by `max_bytes`).
- `BoundedAllocator` accounting is by requested layout size, not
  usable size; infallible allocation paths abort on budget
  exhaustion, as with any failing allocator.
- GPU detection in `getrusty-ai-local` is heuristic (device nodes /
  driver presence, visibility variables); capabilities are
  advertised as degraded for exactly this reason.
- The optional `mistralrs` feature pulls a large third-party tree
  with two documented compatibility pins; it is off by default, but
  its attack surface is correspondingly larger. It currently brings
  in `zip 7.4.0` (via candle-core) with eight known
  archive-extraction advisories and no available update path; they
  are explicitly ignored, with justification and a revisit trigger,
  in `deny.toml`. No Rusty code extracts zip archives, but callers
  enabling `mistralrs` should only load model artifacts from trusted
  sources (ideally SHA-256-pinned through the model store) until
  candle/mistral.rs move to a fixed zip release.

- Verification depth is alpha-grade: unit/property/compile-fail/
  concurrency/end-to-end tests run in the workspace suite, four
  fuzz targets exist with seed corpora, and Miri/fuzz-smoke jobs
  are configured weekly — but neither CI workflow has run on
  GitHub yet, fuzzing so far is smoke-level rather than sustained
  campaigns, and there are no coverage gates or benchmark
  baselines. Treat absence of a known bug as absence of evidence,
  not evidence of absence.
