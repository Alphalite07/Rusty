# Benchmark methodology

**Status: harnesses wired, no baselines.** Criterion (wall-clock)
and gungraun (deterministic instruction/cache counts) benchmark
suites live in `tests/workspace-suite/benches/`, and
`scripts/run-benchmarks.sh` records a report with hardware
metadata. No performance numbers are claimed anywhere in this
repository: smoke runs on shared/virtualised machines prove the
harnesses execute, nothing more. Baselines are pending execution
on named, quiet hardware. Any future number published here must
be reproducible from this protocol.

## Rules for future results

1. **Named hardware and toolchain.** Every result records CPU
   model, core count, RAM, OS/kernel, rustc version, target
   triple, and build profile. Numbers without this metadata are
   not publishable.
2. **Release profile, locked dependencies.** Benchmarks build
   with `--release --locked` against the committed `Cargo.lock`.
3. **Statistical harness.** Criterion (wall-clock) and gungraun
   (instruction counts, Linux + valgrind) are adopted in
   `tests/workspace-suite/benches/`; report medians with
   confidence intervals, never single runs. Warm-up and sample
   counts are recorded.
4. **Baselines before claims.** A baseline run is committed
   before any optimisation it is compared against. Regressions
   are judged against the stored baseline, not memory.
5. **Representative workloads.** Sandbox invocation overhead,
   router negotiation, framing encode/decode, histogram
   recording, and bounded-allocator overhead each get a workload
   shaped like real use, not a micro-loop tuned to flatter.
6. **Honest scope.** Synthetic or simulated results are labelled
   as such and never presented as measurements. Cross-machine
   comparisons are labelled non-comparable.

## What exists today

- `getrusty-perf`'s `LatencyHistogram` for in-process latency
  recording (bucket upper-bound percentile estimates).
- Criterion suite: capability negotiation (clone excluded via
  `iter_batched`), bounded-vs-global allocator round-trip,
  framing round-trip at 1 KiB/64 KiB, histogram recording, and
  sandbox compile+instantiate+call (labelled as such — it is not
  a steady-state invocation cost).
- Gungraun suite: histogram recording and 1 KiB framing
  round-trip. Running it requires valgrind and
  `gungraun-runner`; compiling it does not.
- `scripts/run-benchmarks.sh` captures CPU/OS/toolchain metadata
  alongside criterion output into
  `docs/benchmarks/report-<timestamp>.md`. Review before
  committing: a report from a noisy machine is not a baseline.
- No recorded baselines. Committing the first baseline, on named
  hardware, is future work; see [ROADMAP.md](../../ROADMAP.md).
