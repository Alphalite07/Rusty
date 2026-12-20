//! # `rusty`
//!
//! Optional umbrella facade re-exporting the Rusty ecosystem
//! crates. All integrations are strictly opt-in (`default = []`
//! pulls in nothing at all).
//!
//! Each feature enables the crate it names plus the sub-features
//! that name implies — for example `runtime` enables
//! `rusty-runtime`'s Tokio adapter, and `interop-arrow` /
//! `interop-rkyv` enable the corresponding `rusty-interop`
//! backends. The `full` feature enables everything except the
//! `mistral.rs` local-inference tree, which is available
//! separately as `ai-local-mistralrs` because of its size.
//!
//! Note on naming: the `core` re-export shadows the standard
//! library `core` crate within paths like `rusty::core::...`.
//! That is the conventional facade layout, but inside your own
//! modules prefer importing the crates you use
//! (`use rusty::core::CapabilityId;`) over glob imports to avoid
//! ambiguity with `::core`.

#![forbid(unsafe_code)]

#[cfg(feature = "core")]
pub use rusty_core as core;

#[cfg(feature = "runtime")]
pub use rusty_runtime as runtime;

#[cfg(feature = "sandbox")]
pub use rusty_sandbox as sandbox;

#[cfg(feature = "ai")]
pub use rusty_ai as ai;

#[cfg(feature = "ai-cloud")]
pub use rusty_ai_cloud as ai_cloud;

#[cfg(feature = "ai-local")]
pub use rusty_ai_local as ai_local;

#[cfg(feature = "interop")]
pub use rusty_interop as interop;

#[cfg(feature = "perf")]
pub use rusty_perf as perf;
