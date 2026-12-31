//! Lightweight `smol` executor adapter.
//!
//! Important scheduling property, stated plainly: a
//! `smol::Executor` only runs its tasks while some thread is inside
//! [`SmolExecutor::block_on`] (or `smol::Executor::run` via the
//! escape hatch). Tasks given to
//! [`RuntimeExecutor::spawn_detached`] therefore make **no progress**
//! until the executor is driven; this adapter spawns no background
//! threads of its own. That is the honest trade-off of the
//! lightweight model, and it is why the advertised capability is
//! `runtime.async.lightweight`, not work-stealing.

use core::cell::Cell;
use core::fmt;
use core::future::Future;
use std::sync::Arc;

use getrusty_core::{
    CapabilityDescriptor, CapabilityId, CapabilitySet, ErrorKind, Result, RustyError,
};

use crate::executor::{BoxFuture, RuntimeExecutor, caps};

thread_local! {
    /// Re-entrancy guard for `block_on` on this thread. Nested
    /// `smol::block_on` on the same executor can deadlock (the
    /// outer future waits for work only the inner call would drive,
    /// or vice versa), so it is rejected structurally.
    static IN_SMOL_BLOCK_ON: Cell<bool> = const { Cell::new(false) };
}

/// [`RuntimeExecutor`] backed by a `smol::Executor`.
#[derive(Clone, Default)]
pub struct SmolExecutor {
    inner: Arc<smol::Executor<'static>>,
}

impl fmt::Debug for SmolExecutor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmolExecutor").finish_non_exhaustive()
    }
}

impl SmolExecutor {
    /// Creates a new lightweight `smol` executor. No threads are
    /// spawned; see the module documentation for the driving model.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The underlying `smol::Executor`, as an escape hatch (for
    /// example to drive it from several threads with
    /// `Executor::run`, which this adapter does not abstract).
    #[must_use]
    pub fn inner(&self) -> &smol::Executor<'static> {
        &self.inner
    }

    /// Drives `fut` — and, while it runs, this executor's spawned
    /// tasks — to completion on the current thread.
    ///
    /// # Errors
    /// [`ErrorKind::InvalidInput`] if called re-entrantly from
    /// inside a future already being driven by this adapter's
    /// `block_on` on the same thread.
    pub fn block_on<F: Future>(&self, fut: F) -> Result<F::Output> {
        IN_SMOL_BLOCK_ON.with(|flag| {
            if flag.get() {
                return Err(RustyError::new(
                    ErrorKind::InvalidInput,
                    "cannot call SmolExecutor::block_on re-entrantly on the same thread; \
                     await the future instead",
                ));
            }
            flag.set(true);
            let output = smol::block_on(self.inner.run(fut));
            flag.set(false);
            Ok(output)
        })
    }
}

impl RuntimeExecutor for SmolExecutor {
    fn name(&self) -> &'static str {
        "smol"
    }

    fn capabilities(&self) -> CapabilitySet {
        let mut set = CapabilitySet::new();
        if let Ok(id) = CapabilityId::parse(caps::LIGHTWEIGHT) {
            set.insert(CapabilityDescriptor::available(id).with_attr("runtime", "smol"));
        }
        set
    }

    fn spawn_detached(&self, fut: BoxFuture<'static, ()>) -> Result<()> {
        // The task runs only while the executor is driven; see the
        // module documentation. Detaching is intentional here: the
        // trait contract is fire-and-forget.
        self.inner.spawn(fut).detach();
        Ok(())
    }

    fn block_on_boxed(&self, fut: BoxFuture<'static, Result<()>>) -> Result<()> {
        self.block_on(fut)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    #[test]
    fn block_on_drives_future_and_spawned_tasks() -> Result<()> {
        let exec = SmolExecutor::new();
        let counter = Arc::new(AtomicU32::new(0));
        let counter_clone = Arc::clone(&counter);
        exec.spawn_detached(Box::pin(async move {
            counter_clone.store(9, Ordering::SeqCst);
        }))?;
        // Detached task has not run yet: executor not driven.
        assert_eq!(counter.load(Ordering::SeqCst), 0);
        let output = exec.block_on(async {
            // Yield once so the spawned task gets scheduled.
            smol::future::yield_now().await;
            42u32
        })?;
        assert_eq!(output, 42);
        assert_eq!(counter.load(Ordering::SeqCst), 9);
        Ok(())
    }

    #[test]
    fn nested_block_on_is_structured_error() -> Result<()> {
        let exec = SmolExecutor::new();
        let nested = exec.clone();
        let outcome = exec.block_on(async move { nested.block_on(async { 1u32 }) })?;
        assert!(outcome.is_err());
        if let Err(err) = outcome {
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
        }
        Ok(())
    }

    #[test]
    fn capabilities_claim_lightweight_only() -> Result<()> {
        let exec = SmolExecutor::new();
        let caps_set = exec.capabilities();
        let lightweight = CapabilityId::parse(caps::LIGHTWEIGHT)?;
        assert!(
            caps_set
                .get(&lightweight)
                .is_some_and(|d| d.status.is_usable())
        );
        let work_stealing = CapabilityId::parse(caps::WORK_STEALING)?;
        assert!(caps_set.get(&work_stealing).is_none());
        Ok(())
    }
}
