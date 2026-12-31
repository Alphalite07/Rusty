//! # `getrusty-runtime`
//!
//! Execution-layer interoperability for Rusty:
//!
//! - `#![forbid(unsafe_code)]`
//! - A zero-dependency synchronous-to-asynchronous bridge
//!   ([`bridge::block_on`]) for executor-independent futures.
//! - A runtime-agnostic [`executor::RuntimeExecutor`] trait with
//!   capability discovery, implemented by a Tokio adapter (default
//!   feature) and a `smol` adapter (opt-in feature).
//! - Panic-free nested-`block_on` detection in the Tokio adapter: a
//!   structured [`getrusty_core::ErrorKind::InvalidInput`] error instead
//!   of Tokio's panic.
//! - Cooperative cancellation combinators bound to
//!   [`getrusty_core::ShutdownToken`] ([`bridge::race_with_shutdown`]).
//!
//! `getrusty-core` itself stays executor-free; this crate is where
//! runtime coupling is allowed to live.

#![forbid(unsafe_code)]

pub mod bridge;
pub mod executor;
#[cfg(feature = "smol")]
pub mod smol_adapter;
#[cfg(feature = "tokio")]
pub mod tokio_adapter;

pub use bridge::{CancellableOutcome, block_on, race_with_shutdown};
pub use executor::{BoxFuture, RuntimeExecutor};
#[cfg(feature = "smol")]
pub use smol_adapter::SmolExecutor;
#[cfg(feature = "tokio")]
pub use tokio_adapter::TokioExecutor;
