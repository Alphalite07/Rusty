//! Explicit capability grants and resource budgets for sandboxed
//! executions.
//!
//! A [`SandboxPolicy`] is host configuration, not guest input: it is
//! chosen by the embedding application. [`SandboxPolicy::validate`]
//! therefore exists to catch host misconfiguration that would silently
//! disable isolation (zero quotas, absurd wall-clock budgets), not to
//! defend against the guest — the guest never sees the policy.

use core::time::Duration;

use getrusty_core::{
    CapabilityDescriptor, CapabilityId, CapabilitySet, ErrorKind, Result, RustyError,
};

/// Explicit WASI capability surface granted to a sandboxed component.
///
/// Defaults to [`WasiGrant::None`], refusing all WASI imports at load
/// time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum WasiGrant {
    /// Zero WASI interfaces registered. A component importing any
    /// `wasi:*` interface (or anything other than the bounded
    /// `rusty:sandbox/host-log` import) is rejected at load time,
    /// before any guest code runs.
    #[default]
    None,
    /// Registers WASI Preview 2 with a null context: no environment
    /// variables, no arguments, no preopened directories, closed stdin,
    /// sink stdout/stderr, and TCP, UDP, and IP name lookup explicitly
    /// disabled. This is not zero authority: host wall/monotonic clocks
    /// and the host RNG remain reachable through WASI, exposing
    /// nondeterministic host state to the guest. Requires the `wasi-p2`
    /// crate feature.
    #[cfg(feature = "wasi-p2")]
    MinimalNullContext,
}

/// Resource and security policy enforced on every sandbox invocation.
///
/// All quotas are per invocation and per fresh store; there is no
/// shared budget across calls, so a host that needs aggregate limits
/// (for example per tenant) must enforce them itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxPolicy {
    /// Maximum linear memory allowed per store, in bytes.
    pub max_memory_bytes: usize,
    /// Maximum WebAssembly table elements per store.
    pub max_table_elements: usize,
    /// Maximum deterministic CPU fuel units per invocation.
    pub max_fuel: u64,
    /// Maximum wall-clock execution duration, enforced via epoch
    /// interruption. Resolution is the epoch tick interval (50 ms), so
    /// very small budgets are approximate: a guest may run for up to
    /// roughly one tick beyond a sub-tick budget.
    pub max_wall_time: Duration,
    /// Maximum input payload length, in bytes, accepted from callers.
    pub max_input_bytes: usize,
    /// Maximum output payload length, in bytes, accepted from the
    /// guest. Also bounds guest-reported metadata: each metadata field
    /// and the total metadata size must fit within this cap.
    pub max_output_bytes: usize,
    /// Maximum number of host log entries captured per invocation.
    /// Zero disables log capture entirely.
    pub max_log_entries: usize,
    /// Maximum total bytes across all captured host log messages per
    /// invocation.
    pub max_log_bytes: usize,
    /// Explicit WASI capability grant (default: [`WasiGrant::None`]).
    pub wasi_grant: WasiGrant,
}

impl Default for SandboxPolicy {
    fn default() -> Self {
        Self {
            max_memory_bytes: 16 * 1024 * 1024, // 16 MiB
            max_table_elements: 10_000,
            max_fuel: 10_000_000,
            max_wall_time: Duration::from_secs(5),
            max_input_bytes: 1024 * 1024,  // 1 MiB
            max_output_bytes: 1024 * 1024, // 1 MiB
            max_log_entries: 128,
            max_log_bytes: 32 * 1024, // 32 KiB
            wasi_grant: WasiGrant::None,
        }
    }
}

impl SandboxPolicy {
    /// Upper bound accepted for `max_wall_time`. A policy asking for
    /// more than an hour of wall clock per invocation is treated as a
    /// configuration mistake, not a deliberate choice, because it
    /// effectively disables the timeout.
    pub const MAX_WALL_TIME: Duration = Duration::from_secs(3600);

    /// Returns a tighter profile intended for untrusted AI-invoked
    /// tools.
    #[must_use]
    pub fn strict_agent_tool() -> Self {
        Self {
            max_memory_bytes: 8 * 1024 * 1024, // 8 MiB
            max_table_elements: 4_096,
            max_fuel: 2_000_000,
            max_wall_time: Duration::from_secs(2),
            max_input_bytes: 256 * 1024,
            max_output_bytes: 256 * 1024,
            max_log_entries: 32,
            max_log_bytes: 8 * 1024,
            wasi_grant: WasiGrant::None,
        }
    }

    /// Validates that all policy limits are non-zero where zero would
    /// silently disable isolation, and sane where absurd values would
    /// do the same.
    ///
    /// # Errors
    /// Returns [`ErrorKind::Configuration`] describing the first
    /// invalid limit found.
    pub fn validate(&self) -> Result<()> {
        let invalid =
            |message: &'static str| Err(RustyError::new(ErrorKind::Configuration, message));
        if self.max_memory_bytes < 64 * 1024 {
            return invalid("max_memory_bytes must be at least 65536 (1 WebAssembly memory page)");
        }
        if self.max_table_elements == 0 {
            return invalid("max_table_elements must be greater than zero");
        }
        if self.max_fuel == 0 {
            return invalid("max_fuel must be greater than zero");
        }
        if self.max_wall_time.is_zero() {
            return invalid("max_wall_time must be greater than zero");
        }
        if self.max_wall_time > Self::MAX_WALL_TIME {
            return invalid(
                "max_wall_time must not exceed 3600 seconds; larger budgets effectively disable the timeout",
            );
        }
        if self.max_input_bytes == 0 || self.max_output_bytes == 0 {
            return invalid("max_input_bytes and max_output_bytes must be greater than zero");
        }
        if self.max_log_entries > 0 && self.max_log_bytes == 0 {
            return invalid(
                "max_log_bytes must be greater than zero when log capture is enabled (max_log_entries > 0)",
            );
        }
        Ok(())
    }

    /// Advertises sandbox isolation guarantees into a [`CapabilitySet`]
    /// for ecosystem-wide capability negotiation.
    ///
    /// # Errors
    /// Returns an error only if static capability ID parsing fails,
    /// which cannot happen for the constant IDs used here; the error
    /// is propagated rather than unwrapped to keep the crate panic-free.
    pub fn advertise_capabilities(&self) -> Result<CapabilitySet> {
        let mut caps = CapabilitySet::new();
        caps.insert(
            CapabilityDescriptor::available(CapabilityId::parse("sandbox.wasm.component")?)
                .with_attr("engine", "wasmtime-48-lts"),
        )
        .insert(
            CapabilityDescriptor::available(CapabilityId::parse(
                "sandbox.isolation.memory_bounded",
            )?)
            .with_attr("max_memory_bytes", self.max_memory_bytes.to_string()),
        )
        .insert(
            CapabilityDescriptor::available(CapabilityId::parse("sandbox.isolation.fuel_metered")?)
                .with_attr("max_fuel", self.max_fuel.to_string()),
        )
        .insert(
            CapabilityDescriptor::available(CapabilityId::parse(
                "sandbox.isolation.epoch_bounded",
            )?)
            .with_attr(
                "max_wall_time_ms",
                self.max_wall_time.as_millis().to_string(),
            ),
        );

        let wasi_id = CapabilityId::parse("sandbox.wasi.p2")?;
        match self.wasi_grant {
            WasiGrant::None => {
                caps.insert(CapabilityDescriptor::unavailable(
                    wasi_id,
                    "policy enforces WasiGrant::None (zero-WASI isolation)",
                ));
            }
            #[cfg(feature = "wasi-p2")]
            WasiGrant::MinimalNullContext => {
                caps.insert(CapabilityDescriptor::degraded(
                    wasi_id,
                    "minimal null-context WASI p2 (no fs/network/env; host clocks and RNG remain reachable)",
                ));
            }
        }

        Ok(caps)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_and_strict_policies_validate_cleanly() -> Result<()> {
        SandboxPolicy::default().validate()?;
        SandboxPolicy::strict_agent_tool().validate()?;
        Ok(())
    }

    #[test]
    fn rejects_invalid_quotas() {
        let cases: Vec<SandboxPolicy> = vec![
            SandboxPolicy {
                max_fuel: 0,
                ..SandboxPolicy::default()
            },
            SandboxPolicy {
                max_memory_bytes: 1024,
                ..SandboxPolicy::default()
            },
            SandboxPolicy {
                max_wall_time: Duration::ZERO,
                ..SandboxPolicy::default()
            },
            SandboxPolicy {
                max_wall_time: Duration::from_secs(3601),
                ..SandboxPolicy::default()
            },
            SandboxPolicy {
                max_table_elements: 0,
                ..SandboxPolicy::default()
            },
            SandboxPolicy {
                max_input_bytes: 0,
                ..SandboxPolicy::default()
            },
            SandboxPolicy {
                max_output_bytes: 0,
                ..SandboxPolicy::default()
            },
            SandboxPolicy {
                max_log_entries: 1,
                max_log_bytes: 0,
                ..SandboxPolicy::default()
            },
        ];
        for policy in cases {
            assert!(
                policy.validate().is_err(),
                "policy should be rejected: {policy:?}"
            );
        }
    }

    #[test]
    fn zero_log_entries_disables_capture_and_validates() -> Result<()> {
        let policy = SandboxPolicy {
            max_log_entries: 0,
            max_log_bytes: 0,
            ..SandboxPolicy::default()
        };
        policy.validate()
    }

    #[test]
    fn advertises_expected_isolation_capabilities() -> Result<()> {
        let caps = SandboxPolicy::strict_agent_tool().advertise_capabilities()?;
        let comp = CapabilityId::parse("sandbox.wasm.component")?;
        let wasi = CapabilityId::parse("sandbox.wasi.p2")?;
        assert!(caps.get(&comp).is_some_and(|d| d.status.is_usable()));
        assert!(caps.get(&wasi).is_some_and(|d| !d.status.is_usable()));
        Ok(())
    }
}
