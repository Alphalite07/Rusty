//! Tokio adapter with re-entrancy-safe `block_on` and cooperative
//! shutdown task spawning.

use core::fmt;
use core::future::Future;
use std::sync::Arc;

use getrusty_core::{
    CapabilityDescriptor, CapabilityId, CapabilitySet, ErrorKind, Result, RustyError, ShutdownToken,
};
use tokio::runtime::{Builder, Handle, Runtime, RuntimeFlavor};
use tokio::task::JoinHandle;

use crate::bridge::CancellableOutcome;
use crate::executor::{BoxFuture, RuntimeExecutor, caps};

/// Upper bound accepted for `worker_threads`. Tokio will happily try
/// to spawn absurd thread counts; a configuration value that large
/// is certainly a bug, and failing fast beats exhausting the host.
const MAX_WORKER_THREADS: usize = 512;

#[derive(Clone)]
enum TokioBacking {
    Owned(Arc<Runtime>),
    Borrowed(Handle),
}

/// Tokio runtime adapter implementing [`RuntimeExecutor`].
///
/// Either owns a runtime it built ([`TokioExecutor::new_multi_thread`]
/// / [`TokioExecutor::new_current_thread`]) or borrows the caller's
/// runtime via its [`Handle`] ([`TokioExecutor::from_current`] /
/// [`TokioExecutor::from_handle`]). Dropping the last clone of an
/// owned adapter drops the runtime, which shuts it down (detached
/// tasks are dropped; blocking tasks are awaited by Tokio's drop
/// semantics). A borrowed adapter never shuts the caller's runtime
/// down, but tasks spawned through it after that runtime has shut
/// down will simply never run — Tokio provides no public way to
/// detect that state, so [`RuntimeExecutor::spawn_detached`] cannot
/// report it.
#[derive(Clone)]
pub struct TokioExecutor {
    backing: TokioBacking,
}

impl fmt::Debug for TokioExecutor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mode = match &self.backing {
            TokioBacking::Owned(_) => "owned",
            TokioBacking::Borrowed(_) => "borrowed",
        };
        f.debug_struct("TokioExecutor")
            .field("mode", &mode)
            .field("flavor", &self.handle().runtime_flavor())
            .finish()
    }
}

impl TokioExecutor {
    /// Creates a new multi-threaded Tokio runtime owned by this
    /// adapter. `worker_threads: None` uses Tokio's default (one
    /// worker per available CPU core).
    ///
    /// Only the Tokio drivers enabled by this crate's `tokio`
    /// dependency features are available (`rt`, `rt-multi-thread`,
    /// `macros`, `time`, `sync`): timers and synchronisation work;
    /// Tokio networking/process/signal drivers are not compiled in,
    /// so code needing `tokio::net` must enable those features in
    /// its own dependency graph.
    ///
    /// # Errors
    /// [`ErrorKind::Configuration`] if `worker_threads` is `0` or
    /// above the sanity ceiling; [`ErrorKind::Internal`] if runtime
    /// construction fails.
    pub fn new_multi_thread(worker_threads: Option<usize>) -> Result<Self> {
        let mut builder = Builder::new_multi_thread();
        builder.enable_all().thread_name("rusty-tokio");
        if let Some(n) = worker_threads {
            if n == 0 || n > MAX_WORKER_THREADS {
                return Err(RustyError::new(
                    ErrorKind::Configuration,
                    format!("worker_threads must be between 1 and {MAX_WORKER_THREADS}, got {n}"),
                ));
            }
            builder.worker_threads(n);
        }
        let runtime = builder.build().map_err(|err| {
            RustyError::new(
                ErrorKind::Internal,
                format!("failed to build Tokio multi-thread runtime: {err}"),
            )
            .with_source(err)
        })?;
        Ok(Self {
            backing: TokioBacking::Owned(Arc::new(runtime)),
        })
    }

    /// Creates a new current-thread Tokio runtime owned by this
    /// adapter. Tasks only progress while a thread is inside
    /// `block_on` on this runtime.
    ///
    /// # Errors
    /// [`ErrorKind::Internal`] if runtime construction fails.
    pub fn new_current_thread() -> Result<Self> {
        let runtime = Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|err| {
                RustyError::new(
                    ErrorKind::Internal,
                    format!("failed to build Tokio current-thread runtime: {err}"),
                )
                .with_source(err)
            })?;
        Ok(Self {
            backing: TokioBacking::Owned(Arc::new(runtime)),
        })
    }

    /// Attaches to the caller's currently active Tokio runtime
    /// without spawning a nested thread pool.
    ///
    /// # Errors
    /// [`ErrorKind::Configuration`] if called outside a Tokio
    /// runtime context.
    pub fn from_current() -> Result<Self> {
        let handle = Handle::try_current().map_err(|err| {
            RustyError::new(
                ErrorKind::Configuration,
                format!("no active Tokio runtime in current thread context: {err}"),
            )
        })?;
        Ok(Self::from_handle(handle))
    }

    /// Wraps an existing Tokio [`Handle`] without taking ownership
    /// of its runtime.
    #[must_use]
    pub fn from_handle(handle: Handle) -> Self {
        Self {
            backing: TokioBacking::Borrowed(handle),
        }
    }

    /// The underlying Tokio [`Handle`], as an escape hatch: nothing
    /// in this adapter prevents using Tokio directly.
    #[must_use]
    pub fn handle(&self) -> Handle {
        match &self.backing {
            TokioBacking::Owned(runtime) => runtime.handle().clone(),
            TokioBacking::Borrowed(handle) => handle.clone(),
        }
    }

    /// Drives `fut` to completion on the current thread.
    ///
    /// # Errors
    /// [`ErrorKind::InvalidInput`] if called from inside any Tokio
    /// runtime context, where Tokio itself would panic. The check
    /// is deliberately conservative: it also rejects calls from
    /// `spawn_blocking` threads, where Tokio would in fact allow
    /// `block_on`. From a blocking thread, use
    /// [`crate::bridge::block_on`] for executor-independent futures
    /// or the raw [`Handle`] escape hatch. This adapter cannot
    /// distinguish worker threads from blocking threads through
    /// Tokio's public API, and a structured error beats a panic.
    pub fn block_on<F: Future>(&self, fut: F) -> Result<F::Output> {
        if Handle::try_current().is_ok() {
            return Err(RustyError::new(
                ErrorKind::InvalidInput,
                "cannot call block_on from inside an active Tokio runtime context; \
                 await the future, or spawn it and await the JoinHandle",
            ));
        }
        // Owned runtimes must use `Runtime::block_on`, not
        // `Handle::block_on`: on a current-thread runtime the
        // handle variant merely parks on the future and never
        // drives spawned tasks, so `block_on(async {
        // tokio::spawn(..).await })` would deadlock (verified
        // empirically against tokio 1.x). A borrowed handle has
        // no `Runtime` to drive; for a borrowed current-thread
        // runtime the caller must keep the owning thread inside
        // `Runtime::block_on` for spawned tasks to progress.
        Ok(match &self.backing {
            TokioBacking::Owned(runtime) => runtime.block_on(fut),
            TokioBacking::Borrowed(handle) => handle.block_on(fut),
        })
    }

    /// Spawns a future bound to `token`: if shutdown triggers
    /// first, the task drops `fut` cleanly and resolves to
    /// [`CancellableOutcome::Cancelled`]. Cancellation is biased —
    /// if both complete in the same poll, shutdown wins.
    #[must_use]
    pub fn spawn_cancellable<F, T>(
        &self,
        token: ShutdownToken,
        fut: F,
    ) -> JoinHandle<CancellableOutcome<T>>
    where
        F: Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        self.handle().spawn(async move {
            tokio::select! {
                biased;
                () = token.cancelled() => CancellableOutcome::Cancelled,
                output = fut => CancellableOutcome::Completed(output),
            }
        })
    }

    /// Runs a blocking closure on Tokio's blocking thread pool.
    /// This is the advertised `runtime.async.blocking_pool`
    /// capability; the closure must not call this adapter's
    /// `block_on` (see its documentation).
    #[must_use]
    pub fn spawn_blocking<F, T>(&self, func: F) -> JoinHandle<T>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        self.handle().spawn_blocking(func)
    }
}

impl RuntimeExecutor for TokioExecutor {
    fn name(&self) -> &'static str {
        "tokio"
    }

    fn capabilities(&self) -> CapabilitySet {
        let mut set = CapabilitySet::new();
        let flavor_cap = match self.handle().runtime_flavor() {
            RuntimeFlavor::MultiThread => caps::WORK_STEALING,
            // CurrentThread and any future flavour: claim only the
            // lightweight property we can stand behind.
            _ => caps::LIGHTWEIGHT,
        };
        for cap in [flavor_cap, caps::BLOCKING_POOL] {
            if let Ok(id) = CapabilityId::parse(cap) {
                set.insert(CapabilityDescriptor::available(id).with_attr("runtime", "tokio"));
            }
        }
        set
    }

    fn spawn_detached(&self, fut: BoxFuture<'static, ()>) -> Result<()> {
        // Tokio's Handle::spawn does not panic after runtime
        // shutdown (verified against tokio 1.x in this workspace):
        // the task is accepted and dropped without running. There
        // is no public shutdown probe, so this cannot be reported
        // as an error; see the type-level documentation.
        let _join_handle = self.handle().spawn(fut);
        Ok(())
    }

    fn block_on_boxed(&self, fut: BoxFuture<'static, Result<()>>) -> Result<()> {
        self.block_on(fut)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use getrusty_core::ShutdownController;

    #[test]
    fn rejects_absurd_worker_thread_counts() {
        assert!(TokioExecutor::new_multi_thread(Some(0)).is_err());
        assert!(TokioExecutor::new_multi_thread(Some(usize::MAX)).is_err());
    }

    #[test]
    fn block_on_runs_future_and_returns_output() -> Result<()> {
        let exec = TokioExecutor::new_multi_thread(Some(1))?;
        assert_eq!(exec.block_on(async { 42u32 })?, 42);
        exec.block_on_boxed(Box::pin(async { Ok(()) }))?;
        Ok(())
    }

    #[test]
    fn nested_block_on_is_structured_error_not_panic() -> Result<()> {
        let exec = TokioExecutor::new_multi_thread(Some(1))?;
        let nested = exec.clone();
        let outcome = exec
            .handle()
            .block_on(async move { nested.block_on_boxed(Box::pin(async { Ok(()) })) });
        assert!(outcome.is_err());
        if let Err(err) = outcome {
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(err.message().contains("active Tokio runtime"));
        }
        Ok(())
    }

    #[test]
    fn cancellable_task_terminates_on_shutdown() -> Result<()> {
        let exec = TokioExecutor::new_multi_thread(Some(1))?;
        let controller = ShutdownController::new();
        let join = exec.spawn_cancellable(controller.token(), core::future::pending::<u8>());
        controller.trigger();
        let outcome = exec
            .block_on(join)?
            .map_err(|err| RustyError::new(ErrorKind::Internal, err.to_string()))?;
        assert_eq!(outcome, CancellableOutcome::Cancelled);
        Ok(())
    }

    #[test]
    fn cancellable_task_completes_when_work_wins() -> Result<()> {
        let exec = TokioExecutor::new_current_thread()?;
        let controller = ShutdownController::new();
        let join = exec.spawn_cancellable(controller.token(), async { 5u8 });
        let outcome = exec
            .block_on(join)?
            .map_err(|err| RustyError::new(ErrorKind::Internal, err.to_string()))?;
        assert_eq!(outcome, CancellableOutcome::Completed(5));
        Ok(())
    }

    #[test]
    fn current_thread_block_on_drives_spawned_tasks() -> Result<()> {
        // Regression test: Handle::block_on on a current-thread
        // runtime parks without driving spawned tasks and would
        // deadlock here; owned runtimes use Runtime::block_on.
        let exec = TokioExecutor::new_current_thread()?;
        let value = exec.block_on(async { tokio::spawn(async { 9u32 }).await.ok() })?;
        assert_eq!(value, Some(9));
        Ok(())
    }

    #[test]
    fn capabilities_reflect_runtime_flavor() -> Result<()> {
        let multi = TokioExecutor::new_multi_thread(Some(1))?;
        let caps_set = multi.capabilities();
        let work_stealing = CapabilityId::parse(caps::WORK_STEALING)?;
        assert!(
            caps_set
                .get(&work_stealing)
                .is_some_and(|d| d.status.is_usable())
        );

        let current = TokioExecutor::new_current_thread()?;
        let caps_set = current.capabilities();
        assert!(
            caps_set
                .get(&work_stealing)
                .is_none_or(|d| !d.status.is_usable()),
            "current-thread runtime must not claim work stealing"
        );
        Ok(())
    }

    #[test]
    fn spawn_detached_and_blocking_pool_run() -> Result<()> {
        let exec = TokioExecutor::new_multi_thread(Some(1))?;
        let (tx, rx) = std::sync::mpsc::channel::<u32>();
        exec.spawn_detached(Box::pin(async move {
            let _ = tx.send(11);
        }))?;
        assert_eq!(
            rx.recv_timeout(std::time::Duration::from_secs(5)).ok(),
            Some(11)
        );

        let join = exec.spawn_blocking(|| 23u32);
        let value = exec
            .block_on(join)?
            .map_err(|err| RustyError::new(ErrorKind::Internal, err.to_string()))?;
        assert_eq!(value, 23);
        Ok(())
    }

    #[test]
    fn from_current_outside_runtime_errors() {
        // This test thread is not inside a Tokio runtime.
        assert!(TokioExecutor::from_current().is_err());
    }
}
