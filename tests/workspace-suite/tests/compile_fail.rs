//! Compile-time negative tests enforcing Rusty's type-level
//! security boundaries: `Untrusted<T>` must not be usable where a
//! plain value is expected, and neither `Untrusted<T>` nor
//! `SecretString` may be serializable.
//!
//! The `.stderr` snapshots next to each UI case are
//! rustc-version-sensitive: they were generated with rustc 1.100.1
//! and record the *intended* failure reason. On a toolchain bump,
//! regenerate and re-read them critically — a snapshot that fails
//! for an incidental reason (missing import, renamed item) proves
//! nothing:
//!
//! `TRYBUILD=overwrite cargo test -p getrusty-workspace-suite --test compile_fail`

#![forbid(unsafe_code)]

#[test]
fn taint_and_secret_boundaries_fail_to_compile_when_misused() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/ui/untrusted_cannot_deref.rs");
    t.compile_fail("tests/ui/untrusted_cannot_serialize.rs");
    t.compile_fail("tests/ui/secret_cannot_serialize.rs");
    t.compile_fail("tests/ui/secret_cannot_deref.rs");
}
