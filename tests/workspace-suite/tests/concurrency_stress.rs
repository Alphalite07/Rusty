//! Multi-threaded race, memory-budget, and sandbox isolation
//! stress tests. These are stress tests, not proofs: they run
//! many rounds to make lost wakeups, budget leaks, and
//! cross-guest interference likely to surface, but exhaustive
//! interleaving exploration (Loom/Shuttle) remains future work.

#![forbid(unsafe_code)]

use std::sync::{Arc, Barrier};
use std::thread;

use getrusty_core::{ErrorKind, Result, RustyError, ShutdownController};
use getrusty_perf::BoundedAllocator;
use getrusty_runtime::block_on;
use getrusty_sandbox::{CoreModuleSandbox, SandboxEngine, SandboxPolicy};

#[test]
fn shutdown_controller_has_zero_lost_wakeups_under_concurrent_racing() {
    for _round in 0..100 {
        let controller = Arc::new(ShutdownController::new());
        let barrier = Arc::new(Barrier::new(9));
        let mut handles = Vec::with_capacity(9);

        for idx in 0..8 {
            let token = controller.token();
            let b = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                b.wait();
                if idx % 3 == 0 {
                    // Rapid-drop path: create and immediately drop
                    // the future, racing the trigger. Dropping must
                    // neither lose the wakeup for others nor leave
                    // a stale waker that panics on trigger.
                    drop(token.cancelled());
                } else {
                    block_on(token.cancelled());
                    assert!(token.is_cancelled());
                }
            }));
        }

        let trigger_ctrl = Arc::clone(&controller);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            trigger_ctrl.trigger();
        }));

        for handle in handles {
            assert!(handle.join().is_ok(), "shutdown worker panicked");
        }
        assert!(controller.is_triggered());
    }
}

#[test]
fn bounded_allocator_maintains_strict_ceiling_and_zero_leak_under_contention() {
    let max_bytes = 8 * 1024;
    let alloc = BoundedAllocator::with_global(max_bytes);
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);

    for _ in 0..8 {
        let a = alloc.clone();
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for _ in 0..200 {
                let mut v: Vec<u8, _> = Vec::new_in(a.clone());
                // Fallible reservation: under contention the
                // budget may legitimately refuse, which must be a
                // clean error, never an abort or a ceiling breach.
                if v.try_reserve_exact(1024).is_ok() {
                    v.resize(1024, 0xAB);
                    assert!(v.iter().all(|&byte| byte == 0xAB));
                }
                assert!(a.metrics().live_bytes <= max_bytes);
            }
        }));
    }

    for handle in handles {
        assert!(handle.join().is_ok(), "allocator worker panicked");
    }
    let final_metrics = alloc.metrics();
    assert_eq!(
        final_metrics.live_bytes, 0,
        "budget leaked under contention"
    );
    assert!(final_metrics.peak_bytes <= max_bytes);
    assert!(final_metrics.total_reservations > 0);
}

#[test]
fn shared_sandbox_engine_isolates_concurrent_benign_and_hostile_guests() -> Result<()> {
    let good_wasm = wat::parse_str(
        r#"(module (func (export "run") (param i32) (result i32) local.get 0 i32.const 1 i32.add))"#,
    )
    .map_err(|e| RustyError::new(ErrorKind::Internal, e.to_string()))?;

    let spin_wasm = wat::parse_str(
        r#"(module (func (export "run") (param i32) (result i32) (loop $l br $l) i32.const 0))"#,
    )
    .map_err(|e| RustyError::new(ErrorKind::Internal, e.to_string()))?;

    let engine = SandboxEngine::new()?;
    let mut policy = SandboxPolicy::strict_agent_tool();
    policy.max_fuel = 25_000;
    let sandbox = Arc::new(CoreModuleSandbox::new(engine, policy)?);
    let good_bytes = Arc::new(good_wasm);
    let spin_bytes = Arc::new(spin_wasm);

    let mut handles = Vec::new();
    for worker in 0..8i32 {
        let sb = Arc::clone(&sandbox);
        let good = Arc::clone(&good_bytes);
        let spin = Arc::clone(&spin_bytes);
        handles.push(thread::spawn(move || -> Result<()> {
            if worker % 2 == 0 {
                let rep = sb.run_i32_fn(&good, "run", worker)?;
                assert_eq!(rep.value, worker + 1);
            } else {
                // The hostile guest must exhaust its own fuel
                // budget without affecting benign neighbours.
                match sb.run_i32_fn(&spin, "run", worker) {
                    Ok(rep) => {
                        return Err(RustyError::new(
                            ErrorKind::Internal,
                            format!("spinning guest unexpectedly returned {}", rep.value),
                        ));
                    }
                    Err(err) => assert_eq!(err.kind(), ErrorKind::ResourceExhausted),
                }
            }
            Ok(())
        }));
    }

    for h in handles {
        let thread_res = h
            .join()
            .map_err(|_| RustyError::new(ErrorKind::Internal, "sandbox worker panicked"))?;
        thread_res?;
    }
    Ok(())
}
