# ADR-0003: Taint tracking by type

## Context

AI completions, sandboxed plugin output, and foreign IPC payloads
are attacker-influenced by default. Convention ("remember to
validate") fails silently; debug-printing alone has leaked
payloads in real systems.

## Decision

Untrusted payloads are wrapped in `Untrusted<T>`: no `Deref`, no
`AsRef`, no `Serialize`, redacted `Debug`. The only promotion path
is an explicit validator producing `Validated<T>`, which records
its taint source. Deliberate exceptions (cassette recording,
re-tainting tool output in the sandbox bridge) are documented at
their call sites. Releasing a payload without validation is
possible only through a loudly named audit escape hatch.

## Consequences

- Validation is visible in types and code review.
- Ergonomic friction is real; that is the point. Convenience
  wrappers must not reintroduce silent untainting.
- Framing checksums (CRC32) and structural validation
  (bytecheck, Arrow schema checks) do not untaint: decoded values
  remain `Untrusted` until semantically validated.
