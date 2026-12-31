# ADR-0006: No fake repository metadata

## Context

Generated drafts repeatedly introduced a plausible-looking but
fictional repository URL, author metadata, host profile
overrides, and contact addresses. Fake metadata in a public
repository is worse than missing metadata: it misdirects users
and security reports. Separately, crates.io name checks
(2026-12-19) found `rusty`, `getrusty-core`, `getrusty-sandbox`,
`getrusty-ai`, and `getrusty-cli` already taken by unrelated projects;
`getrusty-runtime`, `getrusty-interop`, `getrusty-perf`, `getrusty-ai-cloud`,
and `getrusty-ai-local` appeared unregistered, which is not a
reservation.

## Decision

Declare no repository/homepage/documentation URL and no authors
until real ones exist. Keep test, fuzz, and benchmark-only packages `publish = false`.
Security reports go through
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
(availability is not a reservation). The crates were renamed from
`rusty-*` to `getrusty-*`; test, fuzz, and benchmark-only packages
remain unpublished.

## Consequences

- Library and CLI packages are prepared for publication under the
  `getrusty-*` names; test, fuzz, and benchmark-only packages remain
  excluded with `publish = false`.
- Documentation must not link to guessed URLs; relative links
  only.
- When real metadata exists, adding it is a deliberate,
  reviewed change across all manifests.
