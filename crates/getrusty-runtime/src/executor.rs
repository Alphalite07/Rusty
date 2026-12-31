//! Common runtime-agnostic executor trait and capability constants.

use core::future::Future;
use core::pin::Pin;

use getrusty_core::{CapabilitySet, Result};

/// Canonical capability identifiers for async execution backends.
pub mod caps {
    /// Multi-threaded work-stealing async task scheduling.
    pub const WORK_STEALING: &str = "runtime.async.work_stealing";
    /// Lightweight single-executor async scheduling (`smol`).
    pub const LIGHTWEIGHT: &str = "runtime.async.lightweight";
    /// Dedicated blocking thread-pool offloading support.
    pub const BLOCKING_POOL: &str = "runtime.async.blocking_pool";
}

/// Object-safe boxed future across runtime boundaries.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Minimal executor interface allowing Rusty subsystems to schedule
/// work without hard-coding a single async runtime.
///
/// The trait is deliberately small and object-safe. Its
/// [`RuntimeExecutor::block_on_boxed`] therefore only drives
/// `Result<()>` futures; adapters additionally expose inherent,
/// generic `block_on` methods for typed outputs. Task handles,
/// timers, and I/O drivers are intentionally not abstracted here —
/// use the concrete adapter (and its escape hatches) for those.
pub trait RuntimeExecutor: Send + Sync {
    /// Human-readable runtime adapter name (e.g. `"tokio"`, `"smol"`).
    fn name(&self) -> &'static str;

    /// Declares runtime scheduling capabilities for negotiation.
    fn capabilities(&self) -> CapabilitySet;

    /// Spawns a detached background task onto the executor.
    ///
    /// Detached tasks are not tracked: dropping the executor or
    /// shutting the runtime down may drop them mid-flight. Use a
    /// concrete adapter's handle-returning spawn (or
    /// [`crate::race_with_shutdown`]) when completion matters.
    ///
    /// # Errors
    /// Returns [`getrusty_core::ErrorKind::Cancelled`] if the executor
    /// is known to be shutting down and cannot accept the task.
    fn spawn_detached(&self, fut: BoxFuture<'static, ()>) -> Result<()>;

    /// Drives a future to completion from a synchronous thread.
    ///
    /// # Errors
    /// Returns [`getrusty_core::ErrorKind::InvalidInput`] on illegal
    /// nested `block_on` (calling this from inside the runtime it
    /// would block), or propagates the future's error.
    fn block_on_boxed(&self, fut: BoxFuture<'static, Result<()>>) -> Result<()>;
}
