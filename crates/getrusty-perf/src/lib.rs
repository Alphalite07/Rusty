//! # `getrusty-perf`
//!
//! Low-overhead performance engineering utilities for Rusty:
//!
//! - [`histogram::LatencyHistogram`]: fixed-memory, zero-allocation
//!   logarithmic nanosecond latency recorder (p50/p95/p99/max as
//!   bucket upper-bound estimates).
//! - [`allocator::BoundedAllocator`]: a delegating
//!   `core::alloc::Allocator` wrapper enforcing a hard live-byte
//!   ceiling with atomic telemetry, for use with `Vec::new_in` /
//!   `Box::new_in` on Rust 1.100.1.
//!
//! This is the only workspace crate containing `unsafe` code: the
//! single `unsafe impl Allocator` delegation in
//! [`allocator`], with its safety argument documented at the impl.
//! Everything else in the crate forbids `unsafe`.

#![deny(unsafe_code)]

pub mod allocator;
pub mod histogram;

pub use allocator::{AllocationMetrics, BoundedAllocator};
pub use histogram::{HistogramSummary, LatencyHistogram};
