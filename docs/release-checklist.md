# Future `getrusty-*` rename checklist

The workspace intentionally remains unpublished. Every crate must keep
`publish = false`; do not run `cargo publish` or upload packages to
crates.io as part of this rename or its verification.

Before starting the rename:

- Confirm the `getrusty` / `getrusty-*` names are still available and
  resolve namespace conflicts with existing projects, crates, and
  repository names. A previous availability check is not a reservation.
- Obtain an explicit release decision and record any required legal,
  trademark, or ownership review. Keep the GitHub project/repository
  name `Rusty` unless that decision explicitly changes it.
- Confirm every package in the root workspace and standalone guest,
  fuzz, and test workspaces is still `publish = false`.

During the rename:

- Rename package names and every internal dependency consistently,
  including optional features, facade re-exports, examples, tests,
  scripts, CI workflows, documentation, and package metadata.
- Search case-insensitively for both old and new names, inspect all
  matches, then regenerate `Cargo.lock` without upgrading unrelated
  dependencies.
- Keep the release version unchanged unless separately approved.
- Preserve `forbid(unsafe_code)`, strict deny lints, dependency policy,
  and the no-publication posture.

Before merging rename changes:

- Run formatting, workspace checks, strict Clippy, tests, feature
  combinations, `cargo deny check`, guest Wasm E2E, CLI doctor, and
  strict audit on supported platforms.
- Review the complete diff for stale crate names and accidental
  changes to package visibility or `publish` metadata.
- Confirm no workflow, script, or checklist invokes `cargo publish`.
- Merge normally; do not force-push. Do not tag or announce a release
  unless a separate release authorization explicitly asks for it.
