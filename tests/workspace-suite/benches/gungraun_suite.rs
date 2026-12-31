//! Deterministic Valgrind instruction/cache benchmarks
//! (gungraun 0.18) for noise-free regression gating in Linux CI.
//!
//! Running these requires valgrind and `gungraun-runner` on the
//! host; compiling them does not. See
//! `docs/benchmarks/METHODOLOGY.md`.

#![forbid(unsafe_code)]
// gungraun's macros generate undocumented modules/constants;
// missing_docs would only flag macro output, not authored code.
#![allow(missing_docs)]

#[cfg(target_os = "linux")]
use core::hint::black_box;
#[cfg(target_os = "linux")]
use getrusty_interop::{CodecId, FrameLimits, decode_frame, encode_frame};
#[cfg(target_os = "linux")]
use getrusty_perf::LatencyHistogram;
#[cfg(target_os = "linux")]
use gungraun::{library_benchmark, library_benchmark_group, main};

#[cfg(target_os = "linux")]
#[library_benchmark]
fn bench_histogram_1000_samples() -> Option<u64> {
    let mut hist = LatencyHistogram::new();
    for i in 1..=1000u64 {
        hist.record_nanos(black_box(i.saturating_mul(250)));
    }
    hist.summarize().map(|s| s.p99_ns)
}

#[cfg(target_os = "linux")]
#[library_benchmark]
fn bench_frame_1k_roundtrip() -> bool {
    let payload = [0x42u8; 1024];
    let limits = FrameLimits::default();
    match encode_frame(CodecId::Json, black_box(&payload), limits) {
        Ok(wire) => decode_frame(black_box(&wire), "gungraun", limits).is_ok(),
        Err(_) => false,
    }
}

#[cfg(target_os = "linux")]
library_benchmark_group!(
    name = core_hot_paths;
    benchmarks = bench_histogram_1000_samples, bench_frame_1k_roundtrip
);

#[cfg(target_os = "linux")]
main!(library_benchmark_groups = core_hot_paths);

/// Non-Linux stub: gungraun requires valgrind, so the bench is a
/// no-op elsewhere (and the dependency is not even built).
#[cfg(not(target_os = "linux"))]
fn main() {}
