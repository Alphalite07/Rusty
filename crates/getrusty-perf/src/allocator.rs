//! Hard-capped, observable delegating allocator built on Rust
//! 1.100's stabilised `core::alloc::Allocator` trait (used via
//! `Vec::new_in` / `Box::new_in` and friends).
//!
//! This module contains the only `unsafe` code in the Rusty
//! workspace: one `unsafe impl Allocator` that delegates every
//! operation, unmodified, to an inner allocator. The safety
//! argument is documented at the impl. All accounting logic around
//! it is safe code.

use core::alloc::{AllocError, Allocator, Layout};
use core::ptr::NonNull;
use core::sync::atomic::{AtomicUsize, Ordering};
use std::alloc::Global;
use std::sync::Arc;

/// Point-in-time allocation telemetry snapshot from a
/// [`BoundedAllocator`]. Values are read from independent atomics,
/// so a snapshot taken concurrently with allocations may mix
/// instants; it is exact when no allocation is in flight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllocationMetrics {
    /// Configured maximum live-byte budget.
    pub max_bytes: usize,
    /// Currently live (reserved and not yet released) bytes.
    pub live_bytes: usize,
    /// High-water mark of `live_bytes` reservations.
    pub peak_bytes: usize,
    /// Cumulative successful reservations (allocations plus the
    /// growth deltas of `grow`/`grow_zeroed`).
    pub total_reservations: usize,
    /// Cumulative reservations rejected for exceeding `max_bytes`
    /// (including size-overflow rejections).
    pub rejected_reservations: usize,
}

#[derive(Debug)]
struct BudgetState {
    max_bytes: usize,
    live_bytes: AtomicUsize,
    peak_bytes: AtomicUsize,
    total_reservations: AtomicUsize,
    rejected_reservations: AtomicUsize,
}

impl BudgetState {
    /// Atomically reserves `delta` bytes against the budget.
    /// Returns `false` (and counts a rejection) if the reservation
    /// would exceed `max_bytes` or overflow `usize`.
    fn try_reserve(&self, delta: usize) -> bool {
        if delta == 0 {
            return true;
        }
        let mut current = self.live_bytes.load(Ordering::Relaxed);
        loop {
            let Some(next) = current.checked_add(delta) else {
                self.rejected_reservations.fetch_add(1, Ordering::Relaxed);
                return false;
            };
            if next > self.max_bytes {
                self.rejected_reservations.fetch_add(1, Ordering::Relaxed);
                return false;
            }
            match self.live_bytes.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    self.peak_bytes.fetch_max(next, Ordering::Relaxed);
                    self.total_reservations.fetch_add(1, Ordering::Relaxed);
                    return true;
                }
                Err(observed) => current = observed,
            }
        }
    }

    /// Releases `delta` previously reserved bytes. Saturating: a
    /// (buggy) over-release clamps at zero instead of wrapping the
    /// counter to a huge value that would wedge the budget forever.
    fn release(&self, delta: usize) {
        if delta == 0 {
            return;
        }
        let _ = self
            .live_bytes
            .try_update(Ordering::AcqRel, Ordering::Relaxed, |current| {
                Some(current.saturating_sub(delta))
            });
    }
}

/// Cloneable, thread-safe delegating [`Allocator`] enforcing a
/// strict hard ceiling (`max_bytes`) on live allocated bytes across
/// every collection sharing the allocator handle.
///
/// Clones share one budget. Accounting is by requested layout size
/// (what collections ask for), not by the inner allocator's usable
/// size, which is the conservative and predictable choice for a
/// budget. Zero-size allocations never consume budget.
///
/// Allocation failure is reported as [`AllocError`] — collections
/// using fallible reservation (`try_reserve`, `try_reserve_exact`)
/// observe a clean error; infallible allocation paths (`push`
/// beyond capacity) will abort via the standard allocation-failure
/// handler, exactly as with any allocator that returns `Err`.
/// Size your budget, and prefer fallible APIs (`Vec::try_reserve`,
/// `Vec::try_reserve_exact`), accordingly.
///
/// The inner allocator `A` must itself satisfy the [`Allocator`]
/// contract, including its clone invariant if `A: Clone` (blocks
/// allocated through one clone must be deallocatable through
/// another). [`Global`] trivially satisfies this.
#[derive(Debug, Clone)]
pub struct BoundedAllocator<A = Global> {
    inner: A,
    state: Arc<BudgetState>,
}

impl BoundedAllocator<Global> {
    /// Creates a bounded allocator backed by the standard
    /// [`Global`] allocator.
    #[must_use]
    pub fn with_global(max_bytes: usize) -> Self {
        Self::new(Global, max_bytes)
    }
}

impl<A> BoundedAllocator<A> {
    /// Wraps `inner` with a hard `max_bytes` live-byte ceiling.
    /// A `max_bytes` of `0` rejects every non-empty allocation.
    #[must_use]
    pub fn new(inner: A, max_bytes: usize) -> Self {
        Self {
            inner,
            state: Arc::new(BudgetState {
                max_bytes,
                live_bytes: AtomicUsize::new(0),
                peak_bytes: AtomicUsize::new(0),
                total_reservations: AtomicUsize::new(0),
                rejected_reservations: AtomicUsize::new(0),
            }),
        }
    }

    /// The configured live-byte ceiling.
    #[must_use]
    pub fn max_bytes(&self) -> usize {
        self.state.max_bytes
    }

    /// Reads an atomic telemetry snapshot. See
    /// [`AllocationMetrics`] for the concurrency caveat.
    #[must_use]
    pub fn metrics(&self) -> AllocationMetrics {
        AllocationMetrics {
            max_bytes: self.state.max_bytes,
            live_bytes: self.state.live_bytes.load(Ordering::Acquire),
            peak_bytes: self.state.peak_bytes.load(Ordering::Acquire),
            total_reservations: self.state.total_reservations.load(Ordering::Acquire),
            rejected_reservations: self.state.rejected_reservations.load(Ordering::Acquire),
        }
    }
}

// SAFETY: `BoundedAllocator<A>` upholds the `Allocator` contract by
// pure delegation:
// 1. Every operation forwards the caller's pointer and layout
//    unmodified to `self.inner`, whose own `Allocator` impl is
//    responsible for the memory it returns. This wrapper performs
//    no pointer arithmetic, transmutation, or aliasing of its own;
//    it only adjusts atomic byte counters around the delegated
//    call, rolling the reservation back if the inner call fails.
// 2. Clone invariant: clones share the `Arc<BudgetState>` and clone
//    `A`. The `Allocator` contract requires an allocator's clones
//    to behave as the same allocator; that property is inherited
//    from `A` (documented as a requirement on `A` in the type
//    docs, and trivially true for `Global`). If `A` is not
//    `Clone`, `BoundedAllocator<A>` is not `Clone` either, so no
//    cross-clone deallocation can arise through this wrapper.
// 3. Returned blocks satisfy the requested layout because the
//    inner allocator's blocks do; the wrapper never shrinks,
//    splits, or reinterprets them.
#[allow(unsafe_code)]
unsafe impl<A: Allocator> Allocator for BoundedAllocator<A> {
    fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
        let size = layout.size();
        if !self.state.try_reserve(size) {
            return Err(AllocError);
        }
        match self.inner.allocate(layout) {
            Ok(ptr) => Ok(ptr),
            Err(err) => {
                // Roll back: a failed inner allocation must not
                // leak budget.
                self.state.release(size);
                Err(err)
            }
        }
    }

    fn allocate_zeroed(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
        let size = layout.size();
        if !self.state.try_reserve(size) {
            return Err(AllocError);
        }
        match self.inner.allocate_zeroed(layout) {
            Ok(ptr) => Ok(ptr),
            Err(err) => {
                self.state.release(size);
                Err(err)
            }
        }
    }

    unsafe fn deallocate(&self, ptr: NonNull<u8>, layout: Layout) {
        // SAFETY: the caller guarantees `ptr` was allocated by this
        // allocator (hence by `self.inner`, possibly through a
        // clone sharing the same inner allocator) with a layout
        // matching `layout`, per the `Allocator::deallocate`
        // contract. Forwarding both unmodified preserves that.
        unsafe { self.inner.deallocate(ptr, layout) };
        self.state.release(layout.size());
    }

    unsafe fn grow(
        &self,
        ptr: NonNull<u8>,
        old_layout: Layout,
        new_layout: Layout,
    ) -> Result<NonNull<[u8]>, AllocError> {
        // Reserve only the delta, so in-place growth is not
        // double-counted against the budget. (Delegating to the
        // inner `grow` also preserves true realloc behaviour
        // instead of the trait default's allocate-copy-deallocate.)
        let delta = new_layout.size().saturating_sub(old_layout.size());
        if !self.state.try_reserve(delta) {
            return Err(AllocError);
        }
        // SAFETY: the caller upholds the `Allocator::grow`
        // preconditions (`ptr` from this allocator with
        // `old_layout`, `new_layout.size() >= old_layout.size()`,
        // matching alignment). Forwarding unmodified preserves
        // them for the inner allocator.
        match unsafe { self.inner.grow(ptr, old_layout, new_layout) } {
            Ok(grown) => Ok(grown),
            Err(err) => {
                self.state.release(delta);
                Err(err)
            }
        }
    }

    unsafe fn grow_zeroed(
        &self,
        ptr: NonNull<u8>,
        old_layout: Layout,
        new_layout: Layout,
    ) -> Result<NonNull<[u8]>, AllocError> {
        let delta = new_layout.size().saturating_sub(old_layout.size());
        if !self.state.try_reserve(delta) {
            return Err(AllocError);
        }
        // SAFETY: as `grow`, with the `grow_zeroed` preconditions.
        match unsafe { self.inner.grow_zeroed(ptr, old_layout, new_layout) } {
            Ok(grown) => Ok(grown),
            Err(err) => {
                self.state.release(delta);
                Err(err)
            }
        }
    }

    unsafe fn shrink(
        &self,
        ptr: NonNull<u8>,
        old_layout: Layout,
        new_layout: Layout,
    ) -> Result<NonNull<[u8]>, AllocError> {
        // SAFETY: the caller upholds the `Allocator::shrink`
        // preconditions (`ptr` from this allocator with
        // `old_layout`, `new_layout.size() <= old_layout.size()`,
        // matching alignment). Forwarding unmodified preserves
        // them. Budget is released only after success, so a failed
        // shrink keeps the original reservation intact.
        let shrunk = unsafe { self.inner.shrink(ptr, old_layout, new_layout) }?;
        self.state
            .release(old_layout.size().saturating_sub(new_layout.size()));
        Ok(shrunk)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_hard_budget_and_reclaims_on_drop() {
        let alloc = BoundedAllocator::with_global(1024);
        {
            let mut vec: Vec<u8, _> = Vec::new_in(alloc.clone());
            assert!(vec.try_reserve_exact(512).is_ok());
            assert_eq!(alloc.metrics().live_bytes, 512);

            // Growing to 2048 total exceeds the 1024 ceiling and
            // fails cleanly; the existing allocation is untouched.
            assert!(vec.try_reserve_exact(2048).is_err());
            assert!(alloc.metrics().rejected_reservations >= 1);
            assert_eq!(alloc.metrics().live_bytes, 512);
        }
        assert_eq!(alloc.metrics().live_bytes, 0);
        assert!(alloc.metrics().peak_bytes >= 512);
    }

    #[test]
    fn exact_boundary_is_admitted_one_more_byte_is_not() {
        let alloc = BoundedAllocator::with_global(256);
        let mut vec: Vec<u8, _> = Vec::new_in(alloc.clone());
        assert!(vec.try_reserve_exact(256).is_ok());
        assert_eq!(alloc.metrics().live_bytes, 256);
        assert!(vec.try_reserve_exact(257).is_err());
        drop(vec);
        assert_eq!(alloc.metrics().live_bytes, 0);
    }

    #[test]
    fn zero_budget_rejects_nonempty_but_admits_zero_sized() {
        let alloc = BoundedAllocator::with_global(0);
        let mut vec: Vec<u8, _> = Vec::new_in(alloc.clone());
        assert!(vec.try_reserve_exact(1).is_err());
        // Zero-sized types never consume budget.
        let boxed: Box<(), _> = Box::new_in((), alloc.clone());
        assert_eq!(alloc.metrics().live_bytes, 0);
        drop(boxed);
        drop(vec);
    }

    #[test]
    fn box_allocations_are_accounted_and_released() {
        let alloc = BoundedAllocator::with_global(1024);
        {
            let boxed: Box<[u64; 16], _> = Box::new_in([7; 16], alloc.clone());
            assert_eq!(boxed[3], 7);
            assert_eq!(alloc.metrics().live_bytes, 128);
        }
        assert_eq!(alloc.metrics().live_bytes, 0);
    }

    #[test]
    fn clones_share_one_budget() {
        let alloc = BoundedAllocator::with_global(512);
        let mut first: Vec<u8, _> = Vec::new_in(alloc.clone());
        let mut second: Vec<u8, _> = Vec::new_in(alloc.clone());
        assert!(first.try_reserve_exact(400).is_ok());
        // 400 + 400 > 512: the shared budget rejects the second.
        assert!(second.try_reserve_exact(400).is_err());
        assert!(second.try_reserve_exact(112).is_ok());
        assert_eq!(alloc.metrics().live_bytes, 512);
    }

    #[test]
    fn grow_and_shrink_accounting_returns_to_zero() {
        let alloc = BoundedAllocator::with_global(8192);
        let mut vec: Vec<u32, _> = Vec::new_in(alloc.clone());
        for i in 0..100u32 {
            vec.push(i);
        }
        let grown_live = alloc.metrics().live_bytes;
        assert!(grown_live >= 400, "live={grown_live}");
        vec.truncate(4);
        vec.shrink_to_fit();
        let shrunk_live = alloc.metrics().live_bytes;
        assert!(shrunk_live < grown_live, "{shrunk_live} !< {grown_live}");
        drop(vec);
        assert_eq!(alloc.metrics().live_bytes, 0);
    }

    #[test]
    fn concurrent_allocations_never_exceed_budget() {
        let alloc = BoundedAllocator::with_global(64 * 1024);
        let mut handles = Vec::new();
        for _ in 0..8 {
            let alloc = alloc.clone();
            handles.push(std::thread::spawn(move || {
                let mut held: Vec<Vec<u8, BoundedAllocator>> = Vec::new();
                for _ in 0..64 {
                    let mut chunk: Vec<u8, _> = Vec::new_in(alloc.clone());
                    if chunk.try_reserve_exact(1024).is_ok() {
                        chunk.resize(1024, 0xAB);
                        held.push(chunk);
                    }
                }
                held
            }));
        }
        let mut all_held = Vec::new();
        for handle in handles {
            if let Ok(held) = handle.join() {
                all_held.extend(held);
            }
        }
        let metrics = alloc.metrics();
        assert!(
            metrics.live_bytes <= 64 * 1024,
            "live {} exceeded budget",
            metrics.live_bytes
        );
        assert_eq!(metrics.live_bytes, all_held.len() * 1024);
        drop(all_held);
        assert_eq!(alloc.metrics().live_bytes, 0);
    }
}
