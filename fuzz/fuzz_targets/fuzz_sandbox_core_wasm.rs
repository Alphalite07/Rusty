#![no_main]
#![forbid(unsafe_code)]

//! Fuzz the core-module sandbox with arbitrary bytes: malformed
//! or hostile modules must be rejected or fuel/time-capped,
//! never hang or escape. Input is size-capped before compilation
//! so the fuzzer spends its budget on structure, not bulk.

use core::time::Duration;
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use getrusty_sandbox::{CoreModuleSandbox, SandboxEngine, SandboxPolicy};

static SANDBOX: OnceLock<Option<CoreModuleSandbox>> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    if data.len() > 128 * 1024 {
        return;
    }
    let sandbox = SANDBOX.get_or_init(|| {
        let engine = SandboxEngine::new().ok()?;
        let mut policy = SandboxPolicy::strict_agent_tool();
        policy.max_fuel = 5_000;
        policy.max_memory_bytes = 256 * 1024;
        policy.max_wall_time = Duration::from_millis(100);
        CoreModuleSandbox::new(engine, policy).ok()
    });
    if let Some(sandbox) = sandbox {
        let _ = sandbox.run_i32_fn(data, "run", 1);
    }
});
