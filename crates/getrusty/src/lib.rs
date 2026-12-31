//! # `rusty`
//!
//! Optional umbrella facade re-exporting the Rusty ecosystem
//! crates. All integrations are strictly opt-in (`default = []`
//! pulls in nothing at all).
//!
//! Each feature enables the crate it names plus the sub-features
//! that name implies — for example `runtime` enables
//! `getrusty-runtime`'s Tokio adapter, and `interop-arrow` /
//! `interop-rkyv` enable the corresponding `getrusty-interop`
//! backends. The `full` feature enables everything except the
//! `mistral.rs` local-inference tree, which is available
//! separately as `ai-local-mistralrs` because of its size.
//!
//! Note on naming: the `core` re-export shadows the standard
//! library `core` crate within paths like `getrusty::core::...`.
//! That is the conventional facade layout, but inside your own
//! modules prefer importing the crates you use
//! (`use getrusty::core::CapabilityId;`) over glob imports to avoid
//! ambiguity with `::core`.

#![forbid(unsafe_code)]

#[cfg(feature = "core")]
pub use getrusty_core as core;

#[cfg(feature = "runtime")]
pub use getrusty_runtime as runtime;

#[cfg(feature = "sandbox")]
pub use getrusty_sandbox as sandbox;

#[cfg(feature = "ai")]
pub use getrusty_ai as ai;

#[cfg(feature = "ai-cloud")]
pub use getrusty_ai_cloud as ai_cloud;

#[cfg(feature = "ai-local")]
pub use getrusty_ai_local as ai_local;

#[cfg(feature = "interop")]
pub use getrusty_interop as interop;

#[cfg(feature = "perf")]
pub use getrusty_perf as perf;
