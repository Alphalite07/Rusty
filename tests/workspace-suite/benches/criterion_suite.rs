//! Wall-clock statistical benchmarks (criterion 0.8) comparing
//! Rusty abstractions against raw baselines.
//!
//! Honesty notes:
//! - The negotiator bench clones its candidate template in the
//!   `iter_batched` setup phase, so the measured routine is
//!   negotiation only, not cloning.
//! - The sandbox bench measures compile + instantiate + call on
//!   every iteration (`run_i32_fn` compiles per call by design);
//!   it is labelled accordingly and is not a pure invocation cost.
//! - No baselines are committed yet; see
//!   `docs/benchmarks/METHODOLOGY.md` before quoting any number.

#![forbid(unsafe_code)]

use core::hint::black_box;
use criterion::{BatchSize, BenchmarkId, Criterion, criterion_group, criterion_main};

use getrusty_core::{
    CapabilityDescriptor, CapabilityId, CapabilityNegotiator, CapabilitySet, Requirement,
};
use getrusty_interop::{CodecId, FrameLimits, decode_frame, encode_frame};
use getrusty_perf::{BoundedAllocator, LatencyHistogram};
use getrusty_sandbox::{CoreModuleSandbox, SandboxEngine, SandboxPolicy};

fn bench_capability_negotiator(c: &mut Criterion) {
    let (Ok(text_id), Ok(grammar_id), Ok(local_id)) = (
        CapabilityId::parse("ai.text.completion"),
        CapabilityId::parse("ai.output.grammar_constrained"),
        CapabilityId::parse("ai.execution.local"),
    ) else {
        return;
    };

    let reqs = vec![
        Requirement::Required {
            id: text_id.clone(),
            allow_degraded: false,
        },
        Requirement::Preferred {
            id: grammar_id.clone(),
            weight: 200,
        },
        Requirement::Preferred {
            id: local_id.clone(),
            weight: 500,
        },
    ];

    let template: Vec<(String, CapabilitySet, usize)> = (0..10)
        .map(|i| {
            let mut set = CapabilitySet::new();
            set.insert(CapabilityDescriptor::available(text_id.clone()));
            if i % 2 == 0 {
                set.insert(CapabilityDescriptor::available(grammar_id.clone()));
            }
            if i == 7 {
                set.insert(CapabilityDescriptor::available(local_id.clone()));
            }
            (format!("provider-{i}"), set, i)
        })
        .collect();

    c.bench_function("capability_negotiator_10_providers", |b| {
        b.iter_batched(
            || template.clone(),
            |candidates| {
                let plan = CapabilityNegotiator::plan(black_box(candidates), black_box(&reqs));
                black_box(plan)
            },
            BatchSize::SmallInput,
        );
    });
}

fn bench_allocator_vs_global(c: &mut Criterion) {
    let mut group = c.benchmark_group("allocator_4k_vec_roundtrip");

    group.bench_function("std_global_baseline", |b| {
        b.iter(|| {
            let mut v = Vec::<u8>::with_capacity(4096);
            v.resize(4096, 1u8);
            black_box(&v);
        });
    });

    let bounded = BoundedAllocator::with_global(1024 * 1024);
    group.bench_function("rusty_bounded_allocator", |b| {
        b.iter(|| {
            let mut v: Vec<u8, _> = Vec::with_capacity_in(4096, bounded.clone());
            v.resize(4096, 1u8);
            black_box(&v);
        });
    });

    group.finish();
}

fn bench_interop_framing(c: &mut Criterion) {
    let mut group = c.benchmark_group("interop_frame_roundtrip");
    let limits = FrameLimits::default();

    for size in [1024usize, 65_536usize] {
        let payload = vec![0x5Au8; size];
        group.bench_with_input(BenchmarkId::from_parameter(size), &payload, |b, data| {
            b.iter(|| {
                if let Ok(wire) = encode_frame(CodecId::Json, black_box(data), limits) {
                    let decoded = decode_frame(black_box(&wire), "bench", limits);
                    let _ = black_box(decoded);
                }
            });
        });
    }
    group.finish();
}

fn bench_histogram_hot_path(c: &mut Criterion) {
    let mut hist = LatencyHistogram::new();
    let mut sample = 1234u64;
    c.bench_function("latency_histogram_record_nanos", |b| {
        b.iter(|| {
            sample = sample
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            hist.record_nanos(black_box(sample & 0x0FFF_FFFF));
        });
    });
    black_box(hist.count());
}

fn bench_sandbox_core_invocation(c: &mut Criterion) {
    let Ok(wasm) = wat::parse_str(
        r#"(module (func (export "double") (param i32) (result i32) local.get 0 i32.const 2 i32.mul))"#,
    ) else {
        return;
    };
    let Ok(engine) = SandboxEngine::new() else {
        return;
    };
    let Ok(sandbox) = CoreModuleSandbox::new(engine, SandboxPolicy::strict_agent_tool()) else {
        return;
    };

    // run_i32_fn compiles the module on every call, so this is a
    // compile+instantiate+call cost, not steady-state invocation.
    c.bench_function("sandbox_core_wasm_compile_instantiate_call", |b| {
        b.iter(|| {
            let report = sandbox.run_i32_fn(black_box(&wasm), "double", black_box(21));
            black_box(report)
        });
    });
}

criterion_group!(
    benches,
    bench_capability_negotiator,
    bench_allocator_vs_global,
    bench_interop_framing,
    bench_histogram_hot_path,
    bench_sandbox_core_invocation
);
criterion_main!(benches);
