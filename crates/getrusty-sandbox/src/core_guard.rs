//! Core WebAssembly module sandbox for pure deterministic computation
//! and self-contained fault-isolation verification (infinite loops,
//! memory bombs, traps).
//!
//! This is a deliberately narrow guard: it runs a single exported
//! `(i32) -> i32` function from a core module with **zero imports**,
//! under the same fuel, memory, table, and epoch boundaries as
//! [`crate::CompiledToolPlugin`]. It exists so hosts (and this
//! crate's tests) can verify the isolation machinery without needing
//! a full component, and so simple pure computations can be sandboxed
//! without the Component Model. Anything needing imports, strings, or
//! richer types belongs in a component plugin instead.

use getrusty_core::{ErrorKind, Result, RustyError};
use wasmtime::{Linker, Module, Store};

use crate::policy::SandboxPolicy;
use crate::runtime::{AuditedLimiter, SandboxEngine, classify_wasmtime_error, compute_epoch_ticks};

/// Maximum length, in bytes, of an export name accepted by
/// [`CoreModuleSandbox::run_i32_fn`].
const MAX_EXPORT_NAME_BYTES: usize = 256;

/// Result of executing a pure core WebAssembly `(i32) -> i32` function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CoreExecutionReport {
    /// Return value produced by the guest function.
    pub value: i32,
    /// Fuel consumed during the call.
    pub fuel_consumed: u64,
}

/// Minimal core-Wasm sandbox enforcing the same fuel, memory, table,
/// and epoch boundaries as [`crate::CompiledToolPlugin`], with zero
/// host imports.
#[derive(Debug, Clone)]
pub struct CoreModuleSandbox {
    engine: SandboxEngine,
    policy: SandboxPolicy,
}

impl CoreModuleSandbox {
    /// Constructs a core module sandbox bound to `engine` and
    /// `policy`.
    ///
    /// # Errors
    /// Returns [`ErrorKind::Configuration`] if `policy` is invalid.
    pub fn new(engine: SandboxEngine, policy: SandboxPolicy) -> Result<Self> {
        policy.validate()?;
        Ok(Self { engine, policy })
    }

    /// Returns the active resource and isolation policy.
    #[must_use]
    pub const fn policy(&self) -> &SandboxPolicy {
        &self.policy
    }

    /// Compiles `wasm_bytes` with zero imports and invokes the
    /// exported function `export_name(input: i32) -> i32` inside a
    /// bounded store.
    ///
    /// A module declaring any import is rejected with
    /// [`ErrorKind::PermissionDenied`] before instantiation: this
    /// guard grants no host capabilities at all.
    ///
    /// # Errors
    /// - [`ErrorKind::InvalidInput`] for malformed module bytes, a
    ///   malformed export name, or a missing/mistyped export.
    /// - [`ErrorKind::PermissionDenied`] if the module declares
    ///   imports.
    /// - [`ErrorKind::ResourceExhausted`] on fuel, memory, table, or
    ///   stack exhaustion.
    /// - [`ErrorKind::Timeout`] on epoch deadline interruption.
    /// - [`ErrorKind::UpstreamFailure`] on guest trap.
    pub fn run_i32_fn(
        &self,
        wasm_bytes: &[u8],
        export_name: &str,
        input: i32,
    ) -> Result<CoreExecutionReport> {
        if export_name.is_empty()
            || export_name.len() > MAX_EXPORT_NAME_BYTES
            || export_name.chars().any(char::is_control)
        {
            return Err(RustyError::new(
                ErrorKind::InvalidInput,
                format!(
                    "export name must be 1..={MAX_EXPORT_NAME_BYTES} bytes without control characters"
                ),
            ));
        }

        let module = Module::new(self.engine.raw_engine(), wasm_bytes).map_err(|err| {
            RustyError::new(
                ErrorKind::InvalidInput,
                format!("invalid core wasm module: {err}"),
            )
        })?;

        if let Some(import) = module.imports().next() {
            return Err(RustyError::new(
                ErrorKind::PermissionDenied,
                format!(
                    "core module import '{}.{}' is not granted; this guard provides zero host imports",
                    import.module(),
                    import.name()
                ),
            ));
        }

        let linker: Linker<AuditedLimiter> = Linker::new(self.engine.raw_engine());
        let mut store = Store::new(
            self.engine.raw_engine(),
            AuditedLimiter::from_policy(&self.policy),
        );
        store.limiter(|lim| lim);
        store.set_fuel(self.policy.max_fuel).map_err(|err| {
            RustyError::new(ErrorKind::Internal, format!("failed to set fuel: {err}"))
        })?;
        store.set_epoch_deadline(compute_epoch_ticks(self.policy.max_wall_time));
        store.epoch_deadline_trap();

        let instance = linker
            .instantiate(&mut store, &module)
            .map_err(|err| classify_wasmtime_error(&err, store.data(), "core_instantiate"))?;

        let func = instance
            .get_typed_func::<i32, i32>(&mut store, export_name)
            .map_err(|err| {
                RustyError::new(
                    ErrorKind::InvalidInput,
                    format!("missing or mistyped export '{export_name}': {err}"),
                )
            })?;

        let value = func
            .call(&mut store, input)
            .map_err(|err| classify_wasmtime_error(&err, store.data(), "core_call"))?;

        // Fuel is always enabled on this engine; the fallback keeps
        // the path panic-free.
        let remaining = store.get_fuel().unwrap_or(0);
        Ok(CoreExecutionReport {
            value,
            fuel_consumed: self.policy.max_fuel.saturating_sub(remaining),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::time::Duration;

    fn parse_wat(src: &str) -> Result<Vec<u8>> {
        wat::parse_str(src).map_err(|e| RustyError::new(ErrorKind::Internal, e.to_string()))
    }

    #[test]
    fn executes_valid_pure_computation_and_meters_fuel() -> Result<()> {
        let wasm = parse_wat(
            r#"
            (module
                (func (export "double") (param i32) (result i32)
                    local.get 0
                    i32.const 2
                    i32.mul))
            "#,
        )?;

        let sandbox =
            CoreModuleSandbox::new(SandboxEngine::new()?, SandboxPolicy::strict_agent_tool())?;
        let report = sandbox.run_i32_fn(&wasm, "double", 21)?;

        assert_eq!(report.value, 42);
        assert!(report.fuel_consumed > 0);
        Ok(())
    }

    #[test]
    fn terminates_infinite_loop_via_fuel_exhaustion() -> Result<()> {
        let wasm = parse_wat(
            r#"
            (module
                (func (export "spin") (param i32) (result i32)
                    (loop $l
                        br $l)
                    i32.const 0))
            "#,
        )?;

        let mut policy = SandboxPolicy::strict_agent_tool();
        policy.max_fuel = 10_000;
        // Generous wall time so fuel, not the epoch, is what fires.
        policy.max_wall_time = Duration::from_secs(30);

        let sandbox = CoreModuleSandbox::new(SandboxEngine::new()?, policy)?;
        let res = sandbox.run_i32_fn(&wasm, "spin", 0);

        assert!(res.is_err());
        if let Err(err) = res {
            assert_eq!(err.kind(), ErrorKind::ResourceExhausted);
            assert!(err.message().contains("fuel"));
        }
        Ok(())
    }

    #[test]
    fn terminates_infinite_loop_via_epoch_timeout() -> Result<()> {
        let wasm = parse_wat(
            r#"
            (module
                (func (export "spin") (param i32) (result i32)
                    (loop $l
                        br $l)
                    i32.const 0))
            "#,
        )?;

        let mut policy = SandboxPolicy::strict_agent_tool();
        // Fuel far beyond what 100 ms of spinning can burn, so the
        // epoch deadline is what must fire.
        policy.max_fuel = u64::MAX / 2;
        policy.max_wall_time = Duration::from_millis(100);

        let sandbox = CoreModuleSandbox::new(SandboxEngine::new()?, policy)?;
        let started = std::time::Instant::now();
        let res = sandbox.run_i32_fn(&wasm, "spin", 0);

        assert!(res.is_err());
        if let Err(err) = res {
            assert_eq!(err.kind(), ErrorKind::Timeout);
        }
        // The guest must actually be stopped promptly, not merely
        // reported as timed out after running to fuel exhaustion.
        assert!(started.elapsed() < Duration::from_secs(10));
        Ok(())
    }

    #[test]
    fn blocks_memory_bomb_via_audited_resource_limiter() -> Result<()> {
        // Attempts to grow to 512 pages (32 MiB) under a 256 KiB cap.
        // memory.grow returns -1 on denial; the guest then traps, and
        // the audited limiter must attribute it to the memory quota.
        let wasm = parse_wat(
            r#"
            (module
                (memory 1)
                (func (export "oom") (param i32) (result i32)
                    i32.const 512
                    memory.grow
                    i32.const -1
                    i32.eq
                    (if (then unreachable))
                    i32.const 0))
            "#,
        )?;

        let mut policy = SandboxPolicy::strict_agent_tool();
        policy.max_memory_bytes = 256 * 1024;

        let sandbox = CoreModuleSandbox::new(SandboxEngine::new()?, policy)?;
        let res = sandbox.run_i32_fn(&wasm, "oom", 0);

        assert!(res.is_err());
        if let Err(err) = res {
            assert_eq!(err.kind(), ErrorKind::ResourceExhausted);
            assert!(err.message().contains("memory quota"));
        }
        Ok(())
    }

    #[test]
    fn survives_guest_trap_without_crashing_host() -> Result<()> {
        let wasm = parse_wat(
            r#"
            (module
                (func (export "boom") (param i32) (result i32)
                    unreachable))
            "#,
        )?;

        let sandbox =
            CoreModuleSandbox::new(SandboxEngine::new()?, SandboxPolicy::strict_agent_tool())?;
        let res = sandbox.run_i32_fn(&wasm, "boom", 0);

        assert!(res.is_err());
        if let Err(err) = res {
            assert_eq!(err.kind(), ErrorKind::UpstreamFailure);
        }
        Ok(())
    }

    #[test]
    fn module_with_imports_is_rejected() -> Result<()> {
        let wasm = parse_wat(
            r#"
            (module
                (import "env" "host_fn" (func (param i32) (result i32)))
                (func (export "f") (param i32) (result i32)
                    local.get 0))
            "#,
        )?;

        let sandbox =
            CoreModuleSandbox::new(SandboxEngine::new()?, SandboxPolicy::strict_agent_tool())?;
        let res = sandbox.run_i32_fn(&wasm, "f", 1);

        assert!(res.is_err());
        if let Err(err) = res {
            assert_eq!(err.kind(), ErrorKind::PermissionDenied);
            assert!(err.message().contains("env.host_fn"));
        }
        Ok(())
    }

    #[test]
    fn missing_export_and_bad_names_are_invalid_input() -> Result<()> {
        let wasm = parse_wat(
            r#"
            (module
                (func (export "double") (param i32) (result i32)
                    local.get 0))
            "#,
        )?;

        let sandbox =
            CoreModuleSandbox::new(SandboxEngine::new()?, SandboxPolicy::strict_agent_tool())?;
        for name in ["nope", "", "bad\nname"] {
            let res = sandbox.run_i32_fn(&wasm, name, 1);
            assert!(res.is_err());
            if let Err(err) = res {
                assert_eq!(err.kind(), ErrorKind::InvalidInput);
            }
        }
        assert!(sandbox.run_i32_fn(b"junk", "double", 1).is_err());
        Ok(())
    }
}
