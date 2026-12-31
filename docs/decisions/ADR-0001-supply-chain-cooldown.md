# ADR-0001: Dependency publish-age cooldown

## Context

Freshly published crate versions are a supply-chain attack
vector (compromised maintainer accounts, typosquats). An early
draft of this project claimed protection via a
`[resolver] min-publish-age` Cargo key. That key does not exist:
cargo 1.100.1 reports it as an unused config key, so the claimed
protection was fictional and was removed.

The corrected key, `[registry] global-min-publish-age`, was then
verified empirically on cargo 1.100.1 (2026-12-19): a bogus-key
control produced an "unused config key" warning while the real
key did not; an invalid value (`"banana"`) is a hard error; and
resolving a new dependency reports locking versions "as of 7 days
ago".

## Decision

`.cargo/config.toml` sets:

```toml
[registry]
global-min-publish-age = "7 days"
```

`cargo getrusty audit` checks for this real key and explicitly
calls out the unrecognised `min-publish-age` spelling as false
protection. This complements, and does not replace, the
committed `Cargo.lock` and the `cargo-deny` policy (licences,
advisories, yanked crates, bans including `rkyv < 0.8.17`).

## Consequences

- Newly resolved versions (adding a dependency, `cargo update`)
  must have been published for at least 7 days. Ordinary builds
  against the committed lockfile are unaffected.
- Urgent security fixes younger than 7 days are delayed during
  updates. Override deliberately with
  `cargo update --config 'registry.global-min-publish-age="0 days"'`
  and record why in the commit/PR description.
- Known accepted risk remains in the opt-in mistral.rs tree:
  eight `zip 7.4.0` advisories with no update path, ignored with
  justification and a revisit trigger in `deny.toml`. The
  cooldown does not mitigate already-locked vulnerable versions;
  advisory gating does that job.

## References

- [Cargo Configuration Reference](https://doc.rust-lang.org/cargo/reference/config.html)
- [cargo-deny Documentation](https://embarkstudios.github.io/cargo-deny/)
- [RustSec Advisory Database](https://github.com/rustsec/advisory-db)
