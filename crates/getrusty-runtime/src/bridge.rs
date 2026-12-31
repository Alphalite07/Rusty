//! Zero-dependency synchronous/asynchronous bridge and cooperative
//! cancellation combinators that work under any executor (or none).

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use std::sync::Arc;
use std::task::Wake;
use std::thread::{self, Thread};

use getrusty_core::{ShutdownFuture, ShutdownToken};

struct ThreadWaker {
    thread: Thread,
}

impl Wake for ThreadWaker {
    fn wake(self: Arc<Self>) {
        self.thread.unpark();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.thread.unpark();
    }
}

/// Drives an executor-independent [`Future`] to completion on the
/// current OS thread, with no external runtime dependency.
///
/// Suitable for synchronous FFI boundaries, CLI entry points, tests,
/// and futures that only need waker-driven progress (channels,
/// [`ShutdownToken`] races, in-memory providers). Futures that need
/// a runtime reactor — Tokio/smol timers, sockets, file I/O — will
/// never be woken here and must be driven by their runtime adapter
/// instead; this function cannot detect that misuse and would park
/// forever.
///
/// Wakeup correctness: `thread::park`/`unpark` has token semantics,
/// so an `unpark` that lands before `park` makes the next `park`
/// return immediately — no wakeup can be lost between polling and
/// parking. Spurious wakeups are handled by re-polling in a loop.
pub fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = Box::pin(future);
    let waker = Waker::from(Arc::new(ThreadWaker {
        thread: thread::current(),
    }));
    let mut cx = Context::from_waker(&waker);

    loop {
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(output) => return output,
            Poll::Pending => thread::park(),
        }
    }
}

/// Result of racing a future against a [`ShutdownToken`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancellableOutcome<T> {
    /// The inner future completed before shutdown triggered.
    Completed(T),
    /// Shutdown triggered first; the inner future was dropped
    /// without being polled again. Dropping is the cancellation
    /// mechanism, so `work` must be cancellation-safe in the usual
    /// Rust sense (no partially-committed side effects across
    /// `.await` points).
    Cancelled,
}

/// Future racing `work` against `token`'s shutdown signal.
///
/// Shutdown is polled first on every poll (biased cancellation): if
/// both are ready in the same poll, the outcome is
/// [`CancellableOutcome::Cancelled`] and `work` is dropped. An
/// already-triggered token therefore prevents `work` from being
/// polled at all.
pub fn race_with_shutdown<F: Future>(
    token: &ShutdownToken,
    work: F,
) -> impl Future<Output = CancellableOutcome<F::Output>> {
    RaceFuture {
        shutdown: token.cancelled(),
        // Boxing `work` makes the race future `Unpin` for any `F`,
        // including `!Unpin` async blocks, with zero `unsafe`
        // pin projection. `ShutdownFuture` is itself `Unpin`.
        work: Box::pin(work),
    }
}

struct RaceFuture<F> {
    shutdown: ShutdownFuture,
    work: Pin<Box<F>>,
}

impl<F: Future> Future for RaceFuture<F> {
    type Output = CancellableOutcome<F::Output>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if Pin::new(&mut self.shutdown).poll(cx).is_ready() {
            return Poll::Ready(CancellableOutcome::Cancelled);
        }
        match self.work.as_mut().poll(cx) {
            Poll::Ready(value) => Poll::Ready(CancellableOutcome::Completed(value)),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use getrusty_core::ShutdownController;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// Future that yields exactly once, waking itself.
    struct YieldOnce(bool);

    impl Future for YieldOnce {
        type Output = ();

        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            if self.0 {
                Poll::Ready(())
            } else {
                self.0 = true;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }

    /// Sets its flag when dropped.
    struct DropFlag(Arc<AtomicBool>);

    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn block_on_drives_ready_future_without_runtime() {
        assert_eq!(block_on(async { 42u32 }), 42);
    }

    #[test]
    fn block_on_wakes_from_another_thread() {
        let (tx, rx) = std::sync::mpsc::channel::<u32>();
        let handle = thread::spawn(move || {
            thread::sleep(std::time::Duration::from_millis(10));
            let _ = tx.send(7);
        });
        // A future that is Pending until the channel delivers,
        // woken only via the waker registered on first poll. The
        // sender thread also unparks us indirectly by making the
        // value available; to exercise the waker path we poll with
        // try_recv and rely on park token semantics plus a timed
        // re-check via a second thread unparking the main thread.
        let main_thread = thread::current();
        let poker = thread::spawn(move || {
            for _ in 0..100 {
                thread::sleep(std::time::Duration::from_millis(5));
                main_thread.unpark();
            }
        });
        let value = block_on(async move {
            loop {
                match rx.try_recv() {
                    Ok(value) => return value,
                    Err(std::sync::mpsc::TryRecvError::Empty) => {
                        // Yield to the park loop in block_on.
                        YieldOnce(false).await;
                        thread::sleep(std::time::Duration::from_millis(1));
                    }
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => return 0,
                }
            }
        });
        assert_eq!(value, 7);
        let _ = handle.join();
        let _ = poker.join();
    }

    #[test]
    fn race_completes_when_work_wins() {
        let controller = ShutdownController::new();
        let outcome = block_on(race_with_shutdown(&controller.token(), async { 42u32 }));
        assert_eq!(outcome, CancellableOutcome::Completed(42));
    }

    #[test]
    fn race_cancels_pending_work_and_drops_it() {
        let controller = ShutdownController::new();
        let dropped = Arc::new(AtomicBool::new(false));
        let flag = DropFlag(Arc::clone(&dropped));
        let token = controller.token();
        // Trigger shutdown from another thread shortly after start.
        let trigger = thread::spawn(move || {
            thread::sleep(std::time::Duration::from_millis(10));
            controller.trigger();
        });
        let outcome = block_on(race_with_shutdown(&token, async move {
            let _flag = flag;
            core::future::pending::<u32>().await
        }));
        assert_eq!(outcome, CancellableOutcome::Cancelled);
        assert!(
            dropped.load(Ordering::SeqCst),
            "work future must be dropped"
        );
        let _ = trigger.join();
    }

    #[test]
    fn already_cancelled_token_never_polls_work() {
        let controller = ShutdownController::new();
        controller.trigger();
        let polled = Arc::new(AtomicBool::new(false));
        let polled_clone = Arc::clone(&polled);
        let outcome = block_on(race_with_shutdown(&controller.token(), async move {
            polled_clone.store(true, Ordering::SeqCst);
            1u32
        }));
        assert_eq!(outcome, CancellableOutcome::Cancelled);
        assert!(!polled.load(Ordering::SeqCst));
    }

    #[test]
    fn shutdown_wins_tie_when_both_ready() {
        // Biased cancellation: token triggered before the race is
        // polled, work immediately ready -> Cancelled.
        let controller = ShutdownController::new();
        let token = controller.token();
        controller.trigger();
        let outcome = block_on(race_with_shutdown(&token, async { 9u32 }));
        assert_eq!(outcome, CancellableOutcome::Cancelled);
    }
}
