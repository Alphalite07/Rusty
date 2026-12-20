# ADR-0006: No fake repository metadata; publish = false

## Context

Generated drafts repeatedly introduced a plausible-looking but
fictional repository URL, author metadata, host profile
overrides, and contact addresses. Fake metadata in a public
repository is worse than missing metadata: it misdirects users
and security reports. Separately, crates.io name checks
(2026-12-19) found `rusty`, `rusty-core`, `rusty-sandbox`,
`rusty-ai`, and `rusty-cli` already taken by unrelated projects;
`rusty-runtime`, `rusty-interop`, `rusty-perf`, `rusty-ai-cloud`,
and `rusty-ai-local` appeared unregistered, which is not a
reservation.

## Decision

Declare no repository/homepage/documentation URL and no authors
until real ones exist. Mark every crate `publish = false` until
the publishable rename is done. Security reports go through
GitHub Security Advisories; no contact email is invented. The
GitHub repository itself can still be called Rusty.

Update (2026-12-20): real authorship (`Anbu Saravanan (Alphalite07)`)
and the real GitHub repository URL
(`https://github.com/Alphalite07/Rusty`) are now declared in the
workspace manifests and licence. The publishable family is decided —
`getrusty`, `getrusty-core`, `getrusty-sandbox`, `getrusty-ai`,
`getrusty-ai-cloud`, `getrusty-ai-local`, `getrusty-cli`,
`getrusty-runtime`, `getrusty-interop`, `getrusty-perf` —
checked available on crates.io as a full family that day
(availability is not a reservation). Renaming the crates from
`rusty-*` to `getrusty-*` is release-prep work before any 0.1.0
publish; it is deliberately not done mid-development.

## Consequences

- The workspace cannot be published to crates.io as-is; that is
  intentional until the `getrusty-*` rename is done.
- Documentation must not link to guessed URLs; relative links
  only.
- When real metadata exists, adding it is a deliberate,
  reviewed change across all manifests.
