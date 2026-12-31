//! Fixed-bucket logarithmic nanosecond latency histogram with zero
//! heap allocations on [`LatencyHistogram::record_nanos`].

#![forbid(unsafe_code)]

use core::time::Duration;

/// 65 buckets: bucket 0 holds exactly `0ns`; bucket `k` (`1..=64`)
/// holds values in `[2^(k-1), 2^k - 1]` (bucket 64 holds
/// `[2^63, u64::MAX]`).
const BUCKET_COUNT: usize = 65;

/// Aggregated latency distribution snapshot (nanoseconds).
///
/// Percentiles are **bucket upper-bound estimates**, not exact
/// order statistics: the true percentile lies within the reported
/// bucket, so the estimate is within a factor of two above the
/// true value (and never above the observed maximum). `min_ns`,
/// `max_ns`, and `count` are exact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistogramSummary {
    /// Total recorded samples.
    pub count: u64,
    /// Exact minimum observed latency (ns).
    pub min_ns: u64,
    /// Bucket upper-bound estimate for p50 (ns).
    pub p50_ns: u64,
    /// Bucket upper-bound estimate for p95 (ns).
    pub p95_ns: u64,
    /// Bucket upper-bound estimate for p99 (ns).
    pub p99_ns: u64,
    /// Exact maximum observed latency (ns).
    pub max_ns: u64,
}

/// Stack-allocated, zero-allocation logarithmic latency histogram.
///
/// Recording is O(1) and allocation-free. Counters saturate rather
/// than wrap (at `u64::MAX` samples, which no real workload
/// reaches); `min_ns`/`max_ns` stay exact regardless.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LatencyHistogram {
    buckets: [u64; BUCKET_COUNT],
    count: u64,
    min_ns: u64,
    max_ns: u64,
}

impl Default for LatencyHistogram {
    fn default() -> Self {
        Self::new()
    }
}

impl LatencyHistogram {
    /// Constructs an empty histogram.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buckets: [0; BUCKET_COUNT],
            count: 0,
            min_ns: u64::MAX,
            max_ns: 0,
        }
    }

    /// Records a single nanosecond sample in O(1) time with zero
    /// allocations.
    pub fn record_nanos(&mut self, nanos: u64) {
        let index = bucket_index(nanos);
        self.buckets[index] = self.buckets[index].saturating_add(1);
        self.count = self.count.saturating_add(1);
        if nanos < self.min_ns {
            self.min_ns = nanos;
        }
        if nanos > self.max_ns {
            self.max_ns = nanos;
        }
    }

    /// Records a [`Duration`] sample. Durations above `u64::MAX`
    /// nanoseconds (~584 years) saturate to `u64::MAX`.
    pub fn record_duration(&mut self, duration: Duration) {
        let nanos = u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX);
        self.record_nanos(nanos);
    }

    /// Number of recorded samples.
    #[must_use]
    pub const fn count(&self) -> u64 {
        self.count
    }

    /// Produces a percentile summary, or `None` if no samples were
    /// recorded.
    #[must_use]
    pub fn summarize(&self) -> Option<HistogramSummary> {
        if self.count == 0 {
            return None;
        }
        Some(HistogramSummary {
            count: self.count,
            min_ns: self.min_ns,
            p50_ns: self.percentile_upper_bound(50),
            p95_ns: self.percentile_upper_bound(95),
            p99_ns: self.percentile_upper_bound(99),
            max_ns: self.max_ns,
        })
    }

    fn percentile_upper_bound(&self, percentile: u64) -> u64 {
        // Nearest-rank: the smallest rank whose cumulative count
        // reaches ceil(percentile% of count), at least 1.
        let rank = self.count.saturating_mul(percentile).div_ceil(100).max(1);
        let mut cumulative: u64 = 0;
        for (index, &bucket_count) in self.buckets.iter().enumerate() {
            cumulative = cumulative.saturating_add(bucket_count);
            if cumulative >= rank {
                return bucket_upper_bound(index).min(self.max_ns);
            }
        }
        self.max_ns
    }
}

const fn bucket_index(nanos: u64) -> usize {
    if nanos == 0 {
        0
    } else {
        // Position of the highest set bit, +1: 1 -> bucket 1,
        // 2..=3 -> bucket 2, ..., 2^63..=u64::MAX -> bucket 64.
        (64 - nanos.leading_zeros()) as usize
    }
}

const fn bucket_upper_bound(index: usize) -> u64 {
    match index {
        0 => 0,
        1..=63 => (1u64 << index) - 1,
        _ => u64::MAX,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_boundaries_are_exact() {
        assert_eq!(bucket_index(0), 0);
        assert_eq!(bucket_index(1), 1);
        assert_eq!(bucket_index(2), 2);
        assert_eq!(bucket_index(3), 2);
        assert_eq!(bucket_index(4), 3);
        assert_eq!(bucket_index(u64::MAX), 64);
        assert_eq!(bucket_upper_bound(0), 0);
        assert_eq!(bucket_upper_bound(1), 1);
        assert_eq!(bucket_upper_bound(2), 3);
        assert_eq!(bucket_upper_bound(64), u64::MAX);
    }

    #[test]
    fn empty_histogram_returns_none() {
        let hist = LatencyHistogram::new();
        assert_eq!(hist.count(), 0);
        assert!(hist.summarize().is_none());
    }

    #[test]
    fn single_sample_percentiles_equal_sample() {
        let mut hist = LatencyHistogram::new();
        hist.record_nanos(1_000);
        let summary = hist.summarize();
        assert!(summary.is_some());
        if let Some(s) = summary {
            assert_eq!(s.count, 1);
            assert_eq!(s.min_ns, 1_000);
            assert_eq!(s.max_ns, 1_000);
            // Upper-bound estimate clamped to observed max.
            assert_eq!(s.p50_ns, 1_000);
            assert_eq!(s.p99_ns, 1_000);
        }
    }

    #[test]
    fn zero_and_max_samples() {
        let mut hist = LatencyHistogram::new();
        hist.record_nanos(0);
        hist.record_duration(Duration::MAX);
        let summary = hist.summarize();
        assert!(summary.is_some());
        if let Some(s) = summary {
            assert_eq!(s.min_ns, 0);
            assert_eq!(s.max_ns, u64::MAX);
            assert_eq!(s.p99_ns, u64::MAX);
        }
    }

    #[test]
    fn percentiles_are_monotonic_upper_bounds() {
        let mut hist = LatencyHistogram::new();
        for i in 1..=100u64 {
            hist.record_nanos(i * 100);
        }
        let summary = hist.summarize();
        assert!(summary.is_some());
        if let Some(s) = summary {
            assert_eq!(s.count, 100);
            assert_eq!(s.min_ns, 100);
            assert_eq!(s.max_ns, 10_000);
            // True p50 = 5_000; estimate is its bucket upper bound
            // (8_191) clamped to max: within 2x above, never below.
            assert!(s.p50_ns >= 5_000, "p50 estimate below true p50");
            assert!(s.p50_ns <= s.p95_ns);
            assert!(s.p95_ns <= s.p99_ns);
            assert!(s.p99_ns <= s.max_ns);
        }
    }
}
