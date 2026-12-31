//! Wasmtime 48 LTS Component Model runtime host implementing the
//! `tool-plugin` world from `wit/rusty-plugin.wit`.

use core::fmt;
use core::time::Duration;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};

use getrusty_core::{ErrorKind, Result, RustyError, TaintSource, Untrusted};
use wasmtime::component::{Component, HasSelf, Linker};
use wasmtime::{Config, Engine, ResourceLimiter, Store, StoreLimits, StoreLimitsBuilder, Trap};

use crate::policy::{SandboxPolicy, WasiGrant};

mod bindings {
    wasmtime::component::bindgen!({
        path: "../../wit",
        world: "tool-plugin",
    });
}

use bindings::exports::rusty::sandbox::tool::{InvocationRequest, ToolError};
use bindings::rusty::sandbox::host_log;
use bindings::{ToolPlugin, ToolPluginPre};

/// Epoch tick granularity used by the background wall-clock watchdog.
const EPOCH_TICK_INTERVAL: Duration = Duration::from_millis(50);

/// Maximum length, in bytes, of host-side identifiers (plugin id,
/// correlation id). These end up in logs and taint provenance, so they
/// are kept short and control-character-free.
const MAX_ID_BYTES: usize = 128;

/// Maximum length, in bytes, of a guest-reported media type.
const MAX_MEDIA_TYPE_BYTES: usize = 128;

/// Guest error messages are truncated to this many bytes before being
/// embedded in a host error, so a guest cannot flood host logs through
/// its error channel.
const MAX_GUEST_ERROR_BYTES: usize = 512;

/// The one import the default world allows, without its version suffix.
const HOST_LOG_IMPORT: &str = "rusty:sandbox/host-log";

/// Severity level emitted by a guest plugin via `host-log`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LogLevel {
    /// Finest diagnostic detail.
    Trace,
    /// Developer debugging message.
    Debug,
    /// Normal operational milestone.
    Info,
    /// Non-fatal anomaly.
    Warn,
    /// Guest-reported error condition.
    Error,
}

impl From<host_log::Level> for LogLevel {
    fn from(level: host_log::Level) -> Self {
        match level {
            host_log::Level::Trace => Self::Trace,
            host_log::Level::Debug => Self::Debug,
            host_log::Level::Info => Self::Info,
            host_log::Level::Warn => Self::Warn,
            host_log::Level::Error => Self::Error,
        }
    }
}

/// Bounded log message captured during a single plugin execution.
///
/// The message is guest-controlled text: treat it as untrusted when
/// displaying or forwarding it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CapturedLogEntry {
    /// Emitted severity level.
    pub level: LogLevel,
    /// Guest log payload. Entries beyond the policy caps are dropped
    /// and counted in [`ToolExecutionReport::dropped_log_entries`].
    pub message: String,
}

/// Self-reported metadata exported by a compiled plugin component.
///
/// Always delivered inside [`Untrusted`]: a plugin can claim any name,
/// version, or schema it likes, so hosts must not use these values for
/// authorization decisions.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ToolMetadata {
    /// Tool identifier claimed by the plugin.
    pub name: String,
    /// Semantic version string claimed by the plugin.
    pub version: String,
    /// Human/model-readable tool description claimed by the plugin.
    pub description: String,
    /// JSON Schema describing the expected input payload, as claimed
    /// by the plugin. Not validated as a schema by the sandbox.
    pub input_schema_json: String,
}

/// Untrusted output returned by a sandboxed tool plugin.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ToolPayload {
    /// Raw JSON string emitted by the plugin. The sandbox bounds its
    /// size but does not parse it; JSON validation is the caller's
    /// job (see `getrusty-ai`'s sandboxed tool bridge).
    pub payload_json: String,
    /// Media type reported by the plugin (for example
    /// `application/json`). Bounded and shape-checked by the sandbox,
    /// but still guest-claimed.
    pub media_type: String,
}

/// Complete telemetry and untrusted output from a single sandbox
/// invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ToolExecutionReport {
    /// Untrusted guest output requiring explicit validation before
    /// privileged use.
    pub output: Untrusted<ToolPayload>,
    /// Deterministic fuel consumed by the guest during execution.
    pub fuel_consumed: u64,
    /// Bounded guest logs captured during execution.
    pub logs: Vec<CapturedLogEntry>,
    /// Number of log entries dropped due to log-flood protection.
    pub dropped_log_entries: usize,
}

/// Wrapper around [`StoreLimits`] recording deterministic quota
/// denials, so out-of-memory and table-limit failures map to
/// [`ErrorKind::ResourceExhausted`] without string-matching trap
/// messages.
pub(crate) struct AuditedLimiter {
    inner: StoreLimits,
    pub(crate) memory_denied: bool,
    pub(crate) table_denied: bool,
}

impl AuditedLimiter {
    pub(crate) fn from_policy(policy: &SandboxPolicy) -> Self {
        let inner = StoreLimitsBuilder::new()
            .memory_size(policy.max_memory_bytes)
            .table_elements(policy.max_table_elements)
            .instances(4)
            .memories(2)
            .tables(4)
            .build();
        Self {
            inner,
            memory_denied: false,
            table_denied: false,
        }
    }
}

impl ResourceLimiter for AuditedLimiter {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        let allowed = self.inner.memory_growing(current, desired, maximum)?;
        if !allowed {
            self.memory_denied = true;
        }
        Ok(allowed)
    }

    fn table_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        let allowed = self.inner.table_growing(current, desired, maximum)?;
        if !allowed {
            self.table_denied = true;
        }
        Ok(allowed)
    }

    fn instances(&self) -> usize {
        self.inner.instances()
    }

    fn tables(&self) -> usize {
        self.inner.tables()
    }

    fn memories(&self) -> usize {
        self.inner.memories()
    }
}

/// Background thread advancing the engine epoch so that per-store
/// epoch deadlines act as wall-clock timeouts.
///
/// Exactly one ticker exists per [`SandboxEngine`]; it is stopped and
/// joined on drop, so engines do not leak threads.
struct EpochTicker {
    stop_signal: Arc<(Mutex<bool>, Condvar)>,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl EpochTicker {
    fn start(engine: Engine) -> Result<Self> {
        let stop_signal = Arc::new((Mutex::new(false), Condvar::new()));
        let worker_signal = Arc::clone(&stop_signal);

        let handle = thread::Builder::new()
            .name("rusty-wasm-epoch".to_string())
            .spawn(move || {
                let (lock, cvar) = &*worker_signal;
                let mut stopped = lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                while !*stopped {
                    let (guard, _) = cvar
                        .wait_timeout(stopped, EPOCH_TICK_INTERVAL)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    stopped = guard;
                    if !*stopped {
                        engine.increment_epoch();
                    }
                }
            })
            .map_err(|err| {
                RustyError::new(
                    ErrorKind::Internal,
                    format!("failed to spawn sandbox epoch watchdog thread: {err}"),
                )
                .with_source(err)
            })?;

        Ok(Self {
            stop_signal,
            handle: Mutex::new(Some(handle)),
        })
    }
}

impl Drop for EpochTicker {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.stop_signal;
        {
            let mut stopped = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *stopped = true;
            cvar.notify_all();
        }
        if let Some(handle) = self
            .handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            // Joining cannot fail in a way the host can act on; the
            // thread only increments an epoch counter. Ignoring the
            // join result is deliberate, not error swallowing.
            let _ = handle.join();
        }
    }
}

/// Shared, thread-safe Wasmtime 48 LTS compilation and isolation
/// engine.
///
/// Create once per process or service and share it across all loaded
/// plugins. Each engine owns one epoch-ticker thread.
#[derive(Clone)]
pub struct SandboxEngine {
    engine: Engine,
    _ticker: Arc<EpochTicker>,
}

impl fmt::Debug for SandboxEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SandboxEngine")
            .field("engine", &"wasmtime::Engine(48-lts)")
            .finish_non_exhaustive()
    }
}

impl SandboxEngine {
    /// Initializes a hardened Wasmtime engine with fuel metering,
    /// epoch interruption, and the Component Model enabled.
    ///
    /// Proposals a tool plugin has no business needing are disabled:
    /// threads (shared memory/atomics), multi-memory, and memory64.
    /// The guest stack is capped at 512 KiB.
    ///
    /// # Errors
    /// Returns [`ErrorKind::Internal`] if Wasmtime engine construction
    /// or epoch watchdog initialization fails.
    pub fn new() -> Result<Self> {
        let mut config = Config::new();
        config.wasm_component_model(true);
        config.consume_fuel(true);
        config.epoch_interruption(true);
        // Threads (shared memory/atomics) are not enabled: the
        // wasmtime `threads` feature is not part of this workspace's
        // dependency declaration, so the proposal is unavailable to
        // guests rather than merely switched off.
        config.wasm_multi_memory(false);
        config.wasm_memory64(false);
        config.max_wasm_stack(512 * 1024);

        let engine = Engine::new(&config).map_err(|err| {
            RustyError::new(
                ErrorKind::Internal,
                format!("failed to initialize Wasmtime engine: {err}"),
            )
        })?;

        let ticker = Arc::new(EpochTicker::start(engine.clone())?);
        Ok(Self {
            engine,
            _ticker: ticker,
        })
    }

    /// Exposes the underlying [`Engine`] for crate-internal guards.
    pub(crate) const fn raw_engine(&self) -> &Engine {
        &self.engine
    }

    /// Compiles and pre-links a WebAssembly Component binary against
    /// the `tool-plugin` world under `policy`.
    ///
    /// The component's declared imports are inspected before linking:
    /// anything other than the bounded host-log import (plus `wasi:*`
    /// interfaces when the policy grants them) is rejected with
    /// [`ErrorKind::PermissionDenied`], so a component asking for the
    /// filesystem or sockets never instantiates.
    ///
    /// # Errors
    /// - [`ErrorKind::Configuration`] if `policy` fails validation.
    /// - [`ErrorKind::InvalidInput`] if `plugin_id` is empty, overlong,
    ///   or contains control characters, or if `wasm_bytes` is not a
    ///   valid component exporting the `tool-plugin` world.
    /// - [`ErrorKind::PermissionDenied`] if the component declares an
    ///   import the policy does not grant.
    pub fn load_tool_plugin(
        &self,
        plugin_id: impl Into<String>,
        wasm_bytes: &[u8],
        policy: SandboxPolicy,
    ) -> Result<CompiledToolPlugin> {
        policy.validate()?;
        let plugin_id = plugin_id.into();
        validate_id("plugin_id", &plugin_id)?;

        let component = Component::from_binary(&self.engine, wasm_bytes).map_err(|err| {
            RustyError::new(
                ErrorKind::InvalidInput,
                format!("failed to compile WebAssembly component: {err:?}"),
            )
        })?;

        reject_disallowed_imports(&component, &self.engine, &policy)?;

        let mut linker: Linker<PluginStoreState> = Linker::new(&self.engine);

        match policy.wasi_grant {
            WasiGrant::None => {
                // Intentionally register zero WASI interfaces.
            }
            #[cfg(feature = "wasi-p2")]
            WasiGrant::MinimalNullContext => {
                wasmtime_wasi::p2::add_to_linker_sync(&mut linker).map_err(|err| {
                    RustyError::new(
                        ErrorKind::Internal,
                        format!("failed to link WASI p2 interfaces: {err}"),
                    )
                })?;
            }
        }

        ToolPlugin::add_to_linker::<_, HasSelf<_>>(&mut linker, |state| state).map_err(|err| {
            RustyError::new(
                ErrorKind::Internal,
                format!("failed to bind tool-plugin host interface: {err}"),
            )
        })?;

        let instance_pre = linker.instantiate_pre(&component).map_err(|err| {
            RustyError::new(
                ErrorKind::InvalidInput,
                format!("component does not satisfy the tool-plugin world: {err:?}"),
            )
        })?;

        let pre = ToolPluginPre::new(instance_pre).map_err(|err| {
            RustyError::new(
                ErrorKind::InvalidInput,
                format!("component does not export the required 'tool-plugin' world: {err:?}"),
            )
        })?;

        Ok(CompiledToolPlugin {
            plugin_id,
            engine: self.clone(),
            pre: Arc::new(pre),
            policy,
        })
    }
}

/// Rejects components whose declared imports exceed the policy grant.
///
/// This is deterministic (based on the component type, not on error
/// strings) and runs before instantiation, so disallowed imports are
/// a load-time [`ErrorKind::PermissionDenied`], never a runtime trap.
fn reject_disallowed_imports(
    component: &Component,
    engine: &Engine,
    policy: &SandboxPolicy,
) -> Result<()> {
    for (name, _item) in component.component_type().imports(engine) {
        let is_host_log = name == HOST_LOG_IMPORT
            || name
                .strip_prefix(HOST_LOG_IMPORT)
                .is_some_and(|rest| rest.starts_with('@'));
        if is_host_log {
            continue;
        }
        let wasi_granted = match policy.wasi_grant {
            WasiGrant::None => false,
            #[cfg(feature = "wasi-p2")]
            WasiGrant::MinimalNullContext => name.starts_with("wasi:"),
        };
        if wasi_granted {
            continue;
        }
        return Err(RustyError::new(
            ErrorKind::PermissionDenied,
            format!(
                "component import '{name}' is not granted by sandbox policy; \
                 the default world allows only '{HOST_LOG_IMPORT}'"
            ),
        ));
    }
    Ok(())
}

/// Validates a host-side identifier that will appear in logs and taint
/// provenance.
fn validate_id(label: &str, value: &str) -> Result<()> {
    if value.is_empty() || value.len() > MAX_ID_BYTES {
        return Err(RustyError::new(
            ErrorKind::InvalidInput,
            format!(
                "{label} must be 1..={MAX_ID_BYTES} bytes, got {}",
                value.len()
            ),
        ));
    }
    if value.chars().any(char::is_control) {
        return Err(RustyError::new(
            ErrorKind::InvalidInput,
            format!("{label} must not contain control characters"),
        ));
    }
    Ok(())
}

/// Truncates a guest-controlled message to a bounded length on a char
/// boundary, marking truncation explicitly.
fn truncate_guest_message(message: &str) -> String {
    if message.len() <= MAX_GUEST_ERROR_BYTES {
        return message.to_string();
    }
    let mut end = MAX_GUEST_ERROR_BYTES;
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...[truncated]", &message[..end])
}

/// Shape-checks a guest-reported media type: bounded, printable ASCII,
/// and containing exactly one `/` separating type and subtype.
fn validate_media_type(media_type: &str) -> Result<()> {
    let valid = !media_type.is_empty()
        && media_type.len() <= MAX_MEDIA_TYPE_BYTES
        && media_type.bytes().all(|b| b.is_ascii_graphic())
        && media_type.matches('/').count() == 1
        && !media_type.starts_with('/')
        && !media_type.ends_with('/');
    if valid {
        Ok(())
    } else {
        Err(RustyError::new(
            ErrorKind::ValidationFailed,
            "plugin reported a malformed or overlong media type",
        ))
    }
}

struct PluginStoreState {
    limiter: AuditedLimiter,
    logs: Vec<CapturedLogEntry>,
    log_bytes_used: usize,
    dropped_logs: usize,
    max_log_entries: usize,
    max_log_bytes: usize,
    #[cfg(feature = "wasi-p2")]
    wasi: wasmtime_wasi::WasiCtx,
    #[cfg(feature = "wasi-p2")]
    table: wasmtime_wasi::ResourceTable,
}

#[cfg(feature = "wasi-p2")]
impl wasmtime_wasi::WasiView for PluginStoreState {
    fn ctx(&mut self) -> wasmtime_wasi::WasiCtxView<'_> {
        wasmtime_wasi::WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

impl host_log::Host for PluginStoreState {
    fn log(&mut self, level: host_log::Level, message: String) {
        if self.logs.len() >= self.max_log_entries {
            self.dropped_logs = self.dropped_logs.saturating_add(1);
            return;
        }
        let next_total = self.log_bytes_used.saturating_add(message.len());
        if next_total > self.max_log_bytes {
            self.dropped_logs = self.dropped_logs.saturating_add(1);
            return;
        }
        self.log_bytes_used = next_total;
        let mapped_level = LogLevel::from(level);

        // Deliberately log only the level and length, never the guest
        // message itself: guest text in host logs is a log-injection
        // and log-flood channel. Captured entries are available to the
        // caller in the execution report.
        #[cfg(feature = "tracing")]
        tracing::debug!(
            level = ?mapped_level,
            message_bytes = message.len(),
            "sandbox guest log captured"
        );

        self.logs.push(CapturedLogEntry {
            level: mapped_level,
            message,
        });
    }
}

/// Pre-compiled, pre-linked WebAssembly Component plugin ready for
/// repeated isolated invocations.
///
/// Cheap to clone; every invocation still runs in a fresh store.
#[derive(Clone)]
pub struct CompiledToolPlugin {
    plugin_id: String,
    engine: SandboxEngine,
    pre: Arc<ToolPluginPre<PluginStoreState>>,
    policy: SandboxPolicy,
}

impl fmt::Debug for CompiledToolPlugin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompiledToolPlugin")
            .field("plugin_id", &self.plugin_id)
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl CompiledToolPlugin {
    /// Returns the registered plugin identifier.
    #[must_use]
    pub fn plugin_id(&self) -> &str {
        &self.plugin_id
    }

    /// Returns the active resource and isolation policy.
    #[must_use]
    pub const fn policy(&self) -> &SandboxPolicy {
        &self.policy
    }

    fn build_fresh_store(&self) -> Result<Store<PluginStoreState>> {
        #[cfg(feature = "wasi-p2")]
        let wasi = {
            // Null context, explicitly: builder defaults already close
            // stdin, sink stdout/stderr, and provide no env/args/
            // preopens, but TCP/UDP are "allowed with all addresses
            // denied" by default, so disable them outright along with
            // IP name lookup. Host clocks and RNG remain reachable;
            // that is documented on WasiGrant::MinimalNullContext.
            let mut builder = wasmtime_wasi::WasiCtx::builder();
            builder.allow_tcp(false);
            builder.allow_udp(false);
            builder.allow_ip_name_lookup(false);
            builder.build()
        };

        let state = PluginStoreState {
            limiter: AuditedLimiter::from_policy(&self.policy),
            logs: Vec::new(),
            log_bytes_used: 0,
            dropped_logs: 0,
            max_log_entries: self.policy.max_log_entries,
            max_log_bytes: self.policy.max_log_bytes,
            #[cfg(feature = "wasi-p2")]
            wasi,
            #[cfg(feature = "wasi-p2")]
            table: wasmtime_wasi::ResourceTable::new(),
        };

        let mut store = Store::new(self.engine.raw_engine(), state);
        store.limiter(|s| &mut s.limiter);
        store.set_fuel(self.policy.max_fuel).map_err(|err| {
            RustyError::new(ErrorKind::Internal, format!("failed to set fuel: {err}"))
        })?;

        // Epoch deadlines in Wasmtime are relative: the deadline is
        // `ticks` epoch increments beyond the current epoch. The
        // engine's ticker thread advances the epoch every
        // EPOCH_TICK_INTERVAL, turning this into a wall-clock budget.
        store.set_epoch_deadline(compute_epoch_ticks(self.policy.max_wall_time));
        store.epoch_deadline_trap();

        Ok(store)
    }

    /// Queries the plugin's self-reported metadata inside a fresh
    /// isolated store, under the same quotas as an invocation.
    ///
    /// Metadata is guest-claimed and returned as [`Untrusted`]; field
    /// sizes are bounded by the policy output cap.
    ///
    /// # Errors
    /// Returns structured sandbox errors on trap, timeout, fuel
    /// exhaustion, OOM, or oversized/empty metadata.
    pub fn describe(&self) -> Result<Untrusted<ToolMetadata>> {
        let mut store = self.build_fresh_store()?;
        let instance = self
            .pre
            .instantiate(&mut store)
            .map_err(|err| classify_wasmtime_error(&err, &store.data().limiter, "instantiate"))?;

        let meta = instance
            .rusty_sandbox_tool()
            .call_describe(&mut store)
            .map_err(|err| classify_wasmtime_error(&err, &store.data().limiter, "describe"))?;

        let total_bytes = meta
            .name
            .len()
            .saturating_add(meta.version.len())
            .saturating_add(meta.description.len())
            .saturating_add(meta.input_schema_json.len());
        if meta.name.is_empty() || total_bytes > self.policy.max_output_bytes {
            return Err(RustyError::new(
                ErrorKind::ResourceExhausted,
                format!(
                    "plugin '{}' metadata is empty-named or exceeds policy max_output_bytes {} ({} bytes)",
                    self.plugin_id, self.policy.max_output_bytes, total_bytes
                ),
            ));
        }

        Ok(Untrusted::new(
            ToolMetadata {
                name: meta.name,
                version: meta.version,
                description: meta.description,
                input_schema_json: meta.input_schema_json,
            },
            TaintSource::SandboxedPlugin {
                plugin_id: self.plugin_id.clone(),
            },
        ))
    }

    /// Executes the plugin's `invoke` export inside a fresh, isolated
    /// store, enforcing input/output byte caps, fuel, memory, table,
    /// and wall-clock budgets.
    ///
    /// # Errors
    /// - [`ErrorKind::InvalidInput`] if `correlation_id` is malformed,
    ///   the input exceeds `max_input_bytes`, or the guest reports
    ///   `tool-error::invalid-input`.
    /// - [`ErrorKind::ResourceExhausted`] on fuel exhaustion, memory
    ///   or table limit denial, or output exceeding
    ///   `max_output_bytes`.
    /// - [`ErrorKind::Timeout`] on epoch deadline interruption.
    /// - [`ErrorKind::PermissionDenied`] if the guest reports
    ///   `tool-error::unauthorized`.
    /// - [`ErrorKind::ValidationFailed`] if the guest reports a
    ///   malformed media type.
    /// - [`ErrorKind::UpstreamFailure`] on guest trap or guest-reported
    ///   execution failure.
    ///
    /// Guest error messages embedded in returned errors are truncated
    /// to a bounded length.
    pub fn invoke(&self, correlation_id: &str, payload_json: &str) -> Result<ToolExecutionReport> {
        validate_id("correlation_id", correlation_id)?;
        if payload_json.len() > self.policy.max_input_bytes {
            return Err(RustyError::new(
                ErrorKind::InvalidInput,
                format!(
                    "sandbox input size {} exceeds policy max_input_bytes {}",
                    payload_json.len(),
                    self.policy.max_input_bytes
                ),
            ));
        }

        let mut store = self.build_fresh_store()?;
        let instance = self
            .pre
            .instantiate(&mut store)
            .map_err(|err| classify_wasmtime_error(&err, &store.data().limiter, "instantiate"))?;

        let req = InvocationRequest {
            correlation_id: correlation_id.to_string(),
            payload_json: payload_json.to_string(),
        };

        let guest_result = instance
            .rusty_sandbox_tool()
            .call_invoke(&mut store, &req)
            .map_err(|err| classify_wasmtime_error(&err, &store.data().limiter, "invoke"))?;

        // Fuel is always enabled on this engine, so get_fuel cannot
        // fail in practice; the fallback keeps the path panic-free.
        let fuel_remaining = store.get_fuel().unwrap_or(0);
        let fuel_consumed = self.policy.max_fuel.saturating_sub(fuel_remaining);

        let response = match guest_result {
            Ok(resp) => resp,
            Err(ToolError::InvalidInput(msg)) => {
                return Err(RustyError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "plugin '{}' rejected input: {}",
                        self.plugin_id,
                        truncate_guest_message(&msg)
                    ),
                ));
            }
            Err(ToolError::Unauthorized(msg)) => {
                return Err(RustyError::new(
                    ErrorKind::PermissionDenied,
                    format!(
                        "plugin '{}' denied authorization: {}",
                        self.plugin_id,
                        truncate_guest_message(&msg)
                    ),
                ));
            }
            Err(ToolError::ExecutionFailed(msg)) => {
                return Err(RustyError::new(
                    ErrorKind::UpstreamFailure,
                    format!(
                        "plugin '{}' execution failed: {}",
                        self.plugin_id,
                        truncate_guest_message(&msg)
                    ),
                ));
            }
        };

        if response.payload_json.len() > self.policy.max_output_bytes {
            return Err(RustyError::new(
                ErrorKind::ResourceExhausted,
                format!(
                    "plugin '{}' output size {} exceeds policy max_output_bytes {}",
                    self.plugin_id,
                    response.payload_json.len(),
                    self.policy.max_output_bytes
                ),
            ));
        }
        validate_media_type(&response.media_type)?;

        let state = store.into_data();
        Ok(ToolExecutionReport {
            output: Untrusted::new(
                ToolPayload {
                    payload_json: response.payload_json,
                    media_type: response.media_type,
                },
                TaintSource::SandboxedPlugin {
                    plugin_id: self.plugin_id.clone(),
                },
            ),
            fuel_consumed,
            logs: state.logs,
            dropped_log_entries: state.dropped_logs,
        })
    }
}

/// Converts a wall-clock budget into epoch ticks, rounding up so the
/// budget is never shortened, and never returning zero.
pub(crate) fn compute_epoch_ticks(wall_time: Duration) -> u64 {
    let tick_ms = EPOCH_TICK_INTERVAL.as_millis();
    let total_ms = wall_time.as_millis();
    let ticks = total_ms.div_ceil(tick_ms);
    u64::try_from(ticks.max(1)).unwrap_or(u64::MAX)
}

/// Maps a Wasmtime failure to a structured [`RustyError`], preferring
/// the audited limiter's deterministic denial flags over trap
/// inspection.
pub(crate) fn classify_wasmtime_error(
    err: &wasmtime::Error,
    limiter: &AuditedLimiter,
    phase: &str,
) -> RustyError {
    if limiter.memory_denied {
        return RustyError::new(
            ErrorKind::ResourceExhausted,
            format!("sandbox guest exceeded linear memory quota during {phase}: {err}"),
        );
    }
    if limiter.table_denied {
        return RustyError::new(
            ErrorKind::ResourceExhausted,
            format!("sandbox guest exceeded table quota during {phase}: {err}"),
        );
    }

    if let Some(trap) = err.downcast_ref::<Trap>() {
        return match trap {
            Trap::OutOfFuel => RustyError::new(
                ErrorKind::ResourceExhausted,
                format!("sandbox guest exhausted CPU fuel budget during {phase}"),
            ),
            Trap::Interrupt => RustyError::new(
                ErrorKind::Timeout,
                format!("sandbox guest exceeded wall-clock epoch deadline during {phase}"),
            ),
            Trap::StackOverflow => RustyError::new(
                ErrorKind::ResourceExhausted,
                format!("sandbox guest overflowed execution stack during {phase}"),
            ),
            other => RustyError::new(
                ErrorKind::UpstreamFailure,
                format!("sandbox guest trapped ({other}) during {phase}"),
            ),
        };
    }

    RustyError::new(
        ErrorKind::UpstreamFailure,
        format!("sandbox error during {phase}: {err}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hand-written component implementing the `tool-plugin` world:
    /// `describe` returns fixed metadata; `invoke` logs one line and
    /// returns a fixed JSON payload, or `invalid-input` for an empty
    /// payload. Canonical-ABI layouts are written out manually.
    const ECHO_COMPONENT_WAT: &str = include_str!("../../../tests/fixtures/echo-component.wat");

    fn load_echo(policy: SandboxPolicy) -> Result<CompiledToolPlugin> {
        let wasm = wat::parse_str(ECHO_COMPONENT_WAT)
            .map_err(|e| RustyError::new(ErrorKind::Internal, e.to_string()))?;
        SandboxEngine::new()?.load_tool_plugin("echo", &wasm, policy)
    }

    #[test]
    fn component_describe_and_invoke_end_to_end() -> Result<()> {
        let plugin = load_echo(SandboxPolicy::strict_agent_tool())?;

        let metadata = plugin.describe()?.validate_with(|m| {
            if m.name == "echo" {
                Ok(m)
            } else {
                Err("unexpected tool name".to_string())
            }
        })?;
        assert_eq!(metadata.get().version, "0.1.0");
        assert_eq!(metadata.get().input_schema_json, "{}");

        let report = plugin.invoke("call-1", "{\"x\":1}")?;
        assert!(report.fuel_consumed > 0);
        assert_eq!(report.logs.len(), 1);
        assert_eq!(report.logs[0].level, LogLevel::Info);
        assert_eq!(report.logs[0].message, "hello from guest");
        assert_eq!(report.dropped_log_entries, 0);
        let output = report
            .output
            .validate_with(|p| -> core::result::Result<ToolPayload, String> { Ok(p) })?;
        assert_eq!(output.get().payload_json, "{\"ok\":true}");
        assert_eq!(output.get().media_type, "application/json");
        Ok(())
    }

    #[test]
    fn component_guest_error_maps_to_structured_error() -> Result<()> {
        let plugin = load_echo(SandboxPolicy::strict_agent_tool())?;
        let res = plugin.invoke("call-2", "");
        assert!(res.is_err());
        if let Err(err) = res {
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(err.message().contains("empty payload"));
        }
        Ok(())
    }

    #[test]
    fn component_importing_wasi_is_rejected_under_none_grant() -> Result<()> {
        let wat_src = r#"
            (component
                (import "wasi:filesystem/types@0.2.0" (instance
                    (export "descriptor" (type (sub resource))))))
        "#;
        let wasm = wat::parse_str(wat_src)
            .map_err(|e| RustyError::new(ErrorKind::Internal, e.to_string()))?;
        let engine = SandboxEngine::new()?;
        let policy = SandboxPolicy {
            wasi_grant: WasiGrant::None,
            ..SandboxPolicy::default()
        };
        let res = engine.load_tool_plugin("evil", &wasm, policy);
        assert!(res.is_err());
        if let Err(err) = res {
            assert_eq!(err.kind(), ErrorKind::PermissionDenied);
            assert!(err.message().contains("wasi:filesystem"));
        }
        Ok(())
    }

    #[test]
    fn invalid_bytes_and_missing_world_are_invalid_input() -> Result<()> {
        let engine = SandboxEngine::new()?;
        let res = engine.load_tool_plugin("junk", b"not wasm at all", SandboxPolicy::default());
        assert!(res.is_err());
        if let Err(err) = res {
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
        }

        // A component with only the allowed import but no tool export.
        let wat_src = r#"
            (component
                (import "rusty:sandbox/host-log@0.1.0" (instance
                    (type $level-def (enum "trace" "debug" "info" "warn" "error"))
                (export "level" (type $level (eq $level-def)))
                    (export "log" (func
                        (param "level" $level)
                        (param "message" string))))))
        "#;
        let wasm = wat::parse_str(wat_src)
            .map_err(|e| RustyError::new(ErrorKind::Internal, e.to_string()))?;
        let res = engine.load_tool_plugin("empty", &wasm, SandboxPolicy::default());
        assert!(res.is_err());
        if let Err(err) = res {
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
        }
        Ok(())
    }

    #[test]
    fn input_cap_and_id_validation_enforced_before_execution() -> Result<()> {
        let mut policy = SandboxPolicy::strict_agent_tool();
        policy.max_input_bytes = 4;
        let plugin = load_echo(policy)?;
        assert!(plugin.invoke("call-3", "{\"too\":\"long\"}").is_err());
        assert!(plugin.invoke("", "{}").is_err());
        assert!(plugin.invoke("bad\nid", "{}").is_err());

        let engine = SandboxEngine::new()?;
        assert!(
            engine
                .load_tool_plugin("", b"", SandboxPolicy::default())
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn guest_message_truncation_is_bounded_and_char_safe() {
        let long = "é".repeat(1_000);
        let truncated = truncate_guest_message(&long);
        assert!(truncated.len() <= MAX_GUEST_ERROR_BYTES + "...[truncated]".len());
        assert!(truncated.ends_with("...[truncated]"));
        assert_eq!(truncate_guest_message("short"), "short");
    }

    #[test]
    fn media_type_shape_checked() {
        assert!(validate_media_type("application/json").is_ok());
        assert!(validate_media_type("application/vnd.example+json").is_ok());
        assert!(validate_media_type("").is_err());
        assert!(validate_media_type("json").is_err());
        assert!(validate_media_type("/json").is_err());
        assert!(validate_media_type("application/").is_err());
        assert!(validate_media_type("a/b/c").is_err());
        assert!(validate_media_type("application/json\nSet-Cookie: x").is_err());
    }
}
