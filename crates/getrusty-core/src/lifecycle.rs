//! Runtime-agnostic cooperative cancellation and graceful shutdown
//! primitives.
//!
//! Works identically across Tokio, `smol`, `compio`, custom executors,
//! and synchronous threads without depending on any async runtime crate:
//! the only contract with an executor is the standard [`Waker`] API.
//!
//! Semantics:
//! - [`ShutdownController`] is the single authority that can trigger
//!   shutdown; it is deliberately not `Clone`. [`ShutdownToken`] is the
//!   cloneable, read-only observer handed to tasks.
//! - Triggering is idempotent and wakes every currently-registered
//!   [`ShutdownFuture`] exactly once.
//! - Dropping the controller does **not** trigger shutdown. Tokens stay
//!   un-cancelled until [`ShutdownController::trigger`] is called, so
//!   callers that need shutdown-on-drop must trigger explicitly (for
//!   example from their own `Drop` impl).
//! - Dropping a pending [`ShutdownFuture`] unregisters its waker, so
//!   waker storage is proportional to the number of *live* futures, not
//!   to the number ever created.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::{Context, Poll, Waker};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

#[derive(Debug, Default)]
struct ShutdownInner {
    /// Wakers of live [`ShutdownFuture`]s, keyed by registration id.
    wakers: BTreeMap<u64, Waker>,
    /// Next registration id. Monotonic, so ids are never reused while a
    /// future holding one is still alive.
    next_id: u64,
}

#[derive(Debug, Default)]
struct ShutdownState {
    cancelled: AtomicBool,
    inner: Mutex<ShutdownInner>,
}

impl ShutdownState {
    fn lock_inner(&self) -> MutexGuard<'_, ShutdownInner> {
        // A poisoned mutex here means another thread panicked while
        // registering or triggering. The guarded data (a waker map and a
        // counter) has no invariant a panic can leave broken, so recover
        // the guard instead of propagating the panic into shutdown paths.
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Controller owning the ability to trigger graceful shutdown across all
/// derived [`ShutdownToken`] clones.
#[derive(Debug, Default)]
pub struct ShutdownController {
    state: Arc<ShutdownState>,
}

impl ShutdownController {
    /// Creates a fresh shutdown controller in the active
    /// (non-cancelled) state.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a cloneable read-only token linked to this controller.
    #[must_use]
    pub fn token(&self) -> ShutdownToken {
        ShutdownToken {
            state: Arc::clone(&self.state),
        }
    }

    /// Triggers cancellation and wakes all awaiting futures.
    ///
    /// Idempotent: subsequent calls are no-ops. Wakers are invoked after
    /// the internal lock is released, so a waker that immediately polls
    /// its future (or triggers shutdown again) cannot deadlock.
    pub fn trigger(&self) {
        let to_wake: Vec<Waker> = {
            let mut inner = self.state.lock_inner();
            if self.state.cancelled.swap(true, Ordering::AcqRel) {
                return;
            }
            core::mem::take(&mut inner.wakers).into_values().collect()
        };

        for waker in to_wake {
            waker.wake();
        }
    }

    /// Returns `true` if shutdown has already been triggered.
    #[must_use]
    pub fn is_triggered(&self) -> bool {
        self.state.cancelled.load(Ordering::Acquire)
    }
}

/// Cloneable, executor-agnostic handle for observing cooperative
/// shutdown.
#[derive(Debug, Clone)]
pub struct ShutdownToken {
    state: Arc<ShutdownState>,
}

impl ShutdownToken {
    /// Non-blocking check for synchronous loops and hot paths.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.state.cancelled.load(Ordering::Acquire)
    }

    /// Returns a `Future` that resolves once the owning
    /// [`ShutdownController`] triggers shutdown. The future is
    /// cancellation-safe: dropping it before it resolves unregisters its
    /// waker and has no other effect.
    #[must_use]
    pub fn cancelled(&self) -> ShutdownFuture {
        ShutdownFuture {
            state: Arc::clone(&self.state),
            registration: None,
        }
    }
}

/// Future returned by [`ShutdownToken::cancelled`].
#[derive(Debug)]
pub struct ShutdownFuture {
    state: Arc<ShutdownState>,
    /// Registration id in the shared waker map, once first polled.
    registration: Option<u64>,
}

impl Future for ShutdownFuture {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.state.cancelled.load(Ordering::Acquire) {
            return Poll::Ready(());
        }

        // Clone the `Arc` first so the lock guard does not borrow `self`
        // while we assign `self.registration` below.
        let state = Arc::clone(&self.state);
        let mut inner = state.lock_inner();

        // Re-check under the lock: `trigger` sets the flag while holding
        // it, so either we observe cancellation here, or our waker is in
        // the map before `trigger` drains it. No wakeup can be lost.
        if state.cancelled.load(Ordering::Acquire) {
            return Poll::Ready(());
        }

        if let Some(id) = self.registration {
            let needs_update = inner
                .wakers
                .get(&id)
                .is_none_or(|waker| !waker.will_wake(cx.waker()));
            if needs_update {
                inner.wakers.insert(id, cx.waker().clone());
            }
        } else {
            // Monotonic ids; wrapping can only collide after 2^64
            // registrations, and the loop skips any id still in use.
            let mut id = inner.next_id;
            while inner.wakers.contains_key(&id) {
                id = id.wrapping_add(1);
            }
            inner.next_id = id.wrapping_add(1);
            inner.wakers.insert(id, cx.waker().clone());
            self.registration = Some(id);
        }

        Poll::Pending
    }
}

impl Drop for ShutdownFuture {
    fn drop(&mut self) {
        if let Some(id) = self.registration.take() {
            self.state.lock_inner().wakers.remove(&id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicUsize;
    use std::task::{Wake, Waker};

    struct CountingWaker(AtomicUsize);

    impl CountingWaker {
        fn new() -> Arc<Self> {
            Arc::new(Self(AtomicUsize::new(0)))
        }

        fn count(&self) -> usize {
            self.0.load(Ordering::SeqCst)
        }
    }

    impl Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn poll_once(fut: &mut ShutdownFuture, counter: &Arc<CountingWaker>) -> Poll<()> {
        let waker = Waker::from(Arc::clone(counter));
        let mut cx = Context::from_waker(&waker);
        Pin::new(fut).poll(&mut cx)
    }

    #[test]
    fn future_wakes_once_and_completes_on_trigger() {
        let controller = ShutdownController::new();
        let token = controller.token();
        let mut fut = token.cancelled();
        let counter = CountingWaker::new();

        assert!(matches!(poll_once(&mut fut, &counter), Poll::Pending));
        assert!(!token.is_cancelled());
        assert!(!controller.is_triggered());

        controller.trigger();
        assert_eq!(counter.count(), 1);
        assert!(token.is_cancelled());
        assert!(controller.is_triggered());
        assert!(matches!(poll_once(&mut fut, &counter), Poll::Ready(())));

        // Idempotent second trigger does not double-wake.
        controller.trigger();
        assert_eq!(counter.count(), 1);
    }

    #[test]
    fn future_created_after_trigger_is_immediately_ready() {
        let controller = ShutdownController::new();
        controller.trigger();
        let mut fut = controller.token().cancelled();
        let counter = CountingWaker::new();
        assert!(matches!(poll_once(&mut fut, &counter), Poll::Ready(())));
        assert_eq!(counter.count(), 0);
    }

    #[test]
    fn dropping_pending_future_unregisters_its_waker() {
        let controller = ShutdownController::new();
        let token = controller.token();
        let counter = CountingWaker::new();

        {
            let mut fut = token.cancelled();
            assert!(matches!(poll_once(&mut fut, &counter), Poll::Pending));
        }

        controller.trigger();
        assert_eq!(counter.count(), 0);
    }

    #[test]
    fn waker_storage_tracks_live_futures_not_total_created() {
        let controller = ShutdownController::new();
        let token = controller.token();
        let counter = CountingWaker::new();

        for _ in 0..1_000 {
            let mut fut = token.cancelled();
            assert!(matches!(poll_once(&mut fut, &counter), Poll::Pending));
            // `fut` is dropped here, unregistering its waker.
        }

        assert!(token.state.lock_inner().wakers.is_empty());
        controller.trigger();
        assert_eq!(counter.count(), 0);
    }

    #[test]
    fn repolling_with_new_waker_replaces_registration() {
        let controller = ShutdownController::new();
        let mut fut = controller.token().cancelled();
        let first = CountingWaker::new();
        let second = CountingWaker::new();

        assert!(matches!(poll_once(&mut fut, &first), Poll::Pending));
        assert!(matches!(poll_once(&mut fut, &second), Poll::Pending));
        controller.trigger();

        assert_eq!(first.count(), 0);
        assert_eq!(second.count(), 1);
    }

    #[test]
    fn cloned_tokens_observe_the_same_shutdown() {
        let controller = ShutdownController::new();
        let token_a = controller.token();
        let token_b = token_a.clone();
        controller.trigger();
        assert!(token_a.is_cancelled());
        assert!(token_b.is_cancelled());
    }

    #[test]
    fn dropping_controller_does_not_trigger_shutdown() {
        let token = {
            let controller = ShutdownController::new();
            controller.token()
        };
        assert!(!token.is_cancelled());
    }

    #[test]
    fn concurrent_triggers_wake_exactly_once() {
        let controller = Arc::new(ShutdownController::new());
        let mut fut = controller.token().cancelled();
        let counter = CountingWaker::new();
        assert!(matches!(poll_once(&mut fut, &counter), Poll::Pending));

        let threads: Vec<_> = (0..8)
            .map(|_| {
                let controller = Arc::clone(&controller);
                std::thread::spawn(move || controller.trigger())
            })
            .collect();
        for thread in threads {
            assert!(thread.join().is_ok());
        }

        assert_eq!(counter.count(), 1);
        assert!(matches!(poll_once(&mut fut, &counter), Poll::Ready(())));
    }

    #[test]
    fn types_are_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<ShutdownController>();
        assert_send_sync::<ShutdownToken>();
        assert_send_sync::<ShutdownFuture>();
    }
}
