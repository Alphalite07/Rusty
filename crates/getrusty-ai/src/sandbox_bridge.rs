//! Security bridge executing untrusted AI model tool calls strictly
//! inside allowlisted [`getrusty_sandbox::CompiledToolPlugin`]
//! WebAssembly sandboxes.

use std::collections::BTreeMap;
use std::sync::Arc;

use getrusty_core::{ErrorKind, Result, RustyError, TaintSource, Untrusted};
use getrusty_sandbox::CompiledToolPlugin;

use crate::types::{ToolCall, ToolExecutionOutput, validate_id, validate_tool_name};

/// Maximum size, in bytes, of model-supplied tool arguments accepted
/// by the bridge, checked before any JSON parsing so a model cannot
/// make the host parse unbounded input. The plugin's own sandbox
/// policy input cap may be tighter and is enforced again at
/// invocation.
pub const MAX_TOOL_ARGUMENT_BYTES: usize = 256 * 1024;

/// Allowlist registry binding validated tool names to isolated
/// Wasmtime Component plugins.
///
/// Registration is the authorization decision: a tool the model asks
/// for that is not registered here is denied, however plausible the
/// request looks. Registering the same name twice is an error rather
/// than a silent overwrite, so an allowlist cannot be quietly
/// repointed at a different plugin.
#[derive(Debug, Default, Clone)]
pub struct SandboxedToolRegistry {
    tools: BTreeMap<String, Arc<CompiledToolPlugin>>,
}

impl SandboxedToolRegistry {
    /// Creates an empty allowlist registry, which denies every call.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a compiled sandboxed plugin under a validated tool
    /// name.
    ///
    /// # Errors
    /// Returns [`ErrorKind::InvalidInput`] if `tool_name` violates
    /// `[a-z0-9_-]{1,64}` or is already registered.
    pub fn register(
        &mut self,
        tool_name: impl Into<String>,
        plugin: Arc<CompiledToolPlugin>,
    ) -> Result<&mut Self> {
        let name = tool_name.into();
        validate_tool_name(&name)?;
        if self.tools.contains_key(&name) {
            return Err(RustyError::new(
                ErrorKind::InvalidInput,
                format!("tool '{name}' is already registered in the sandbox allowlist"),
            ));
        }
        self.tools.insert(name, plugin);
        Ok(self)
    }

    /// Returns the allowlisted tool names in sorted order.
    #[must_use]
    pub fn tool_names(&self) -> Vec<&str> {
        self.tools.keys().map(String::as_str).collect()
    }

    /// Validates an [`Untrusted<ToolCall>`] emitted by an AI model
    /// against the allowlist, argument size cap, and JSON syntax
    /// rules, executes the corresponding plugin inside its
    /// fuel/memory/timeout-capped Wasmtime sandbox, and returns the
    /// tool output wrapped in [`Untrusted<ToolExecutionOutput>`].
    ///
    /// The output stays tainted: sandboxing bounds what the tool can
    /// *do*, not whether what it *says* is true. The payload is
    /// additionally required to be valid JSON, since
    /// [`ToolExecutionOutput::payload_json`] promises JSON to
    /// downstream consumers. Domain-level tool failures reported by
    /// the guest surface as structured errors from the sandbox, so a
    /// successful return always has `is_error == false`.
    ///
    /// # Errors
    /// - [`ErrorKind::ValidationFailed`] if the call id or tool name
    ///   is malformed, arguments exceed the size cap or are not valid
    ///   JSON, or the plugin output is not valid JSON.
    /// - [`ErrorKind::PermissionDenied`] if the model requested a
    ///   tool that is not allowlisted.
    /// - Sandbox errors ([`ErrorKind::ResourceExhausted`],
    ///   [`ErrorKind::Timeout`], [`ErrorKind::UpstreamFailure`], …)
    ///   if the plugin exceeds its resource policy or traps.
    pub fn execute_untrusted_call(
        &self,
        untrusted_call: Untrusted<ToolCall>,
    ) -> Result<Untrusted<ToolExecutionOutput>> {
        let validated =
            untrusted_call.validate_with(|call| -> core::result::Result<ToolCall, String> {
                validate_id("call_id", &call.call_id).map_err(|e| e.to_string())?;
                validate_tool_name(&call.name).map_err(|e| e.to_string())?;
                if call.arguments_json.len() > MAX_TOOL_ARGUMENT_BYTES {
                    return Err(format!(
                        "tool arguments size {} exceeds bridge cap {MAX_TOOL_ARGUMENT_BYTES}",
                        call.arguments_json.len()
                    ));
                }
                let _: serde_json::Value = serde_json::from_str(&call.arguments_json)
                    .map_err(|e| format!("tool arguments must be valid JSON: {e}"))?;
                Ok(call)
            })?;

        let call = validated.into_inner();
        let plugin = self.tools.get(&call.name).ok_or_else(|| {
            RustyError::new(
                ErrorKind::PermissionDenied,
                format!(
                    "model requested tool '{}' which is not registered in the sandbox allowlist",
                    call.name
                ),
            )
        })?;

        let report = plugin.invoke(&call.call_id, &call.arguments_json)?;
        let plugin_id = plugin.plugin_id().to_string();

        // The payload crosses from one tainted wrapper to another.
        // into_unvalidated_for_audit is used only to re-taint it
        // immediately as ToolExecutionOutput with sandbox provenance,
        // after JSON validation; it is never exposed untainted.
        let raw_payload = report.output.into_unvalidated_for_audit(
            "re-tainted immediately into Untrusted<ToolExecutionOutput> after JSON validation",
        );
        let _: serde_json::Value =
            serde_json::from_str(&raw_payload.payload_json).map_err(|err| {
                RustyError::new(
                    ErrorKind::ValidationFailed,
                    format!(
                        "sandboxed tool '{}' returned non-JSON payload: {err}",
                        call.name
                    ),
                )
            })?;

        Ok(Untrusted::new(
            ToolExecutionOutput {
                call_id: call.call_id,
                tool_name: call.name,
                payload_json: raw_payload.payload_json,
                is_error: false,
            },
            TaintSource::SandboxedPlugin { plugin_id },
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use getrusty_core::taint::untrusted_ai_output;

    fn call(name: &str, arguments_json: String) -> Untrusted<ToolCall> {
        untrusted_ai_output(
            "cloud-llm",
            ToolCall {
                call_id: "call_1".to_string(),
                name: name.to_string(),
                arguments_json,
            },
        )
    }

    #[test]
    fn denies_hallucinated_or_unregistered_model_tool_call() {
        let registry = SandboxedToolRegistry::new();
        let res = registry
            .execute_untrusted_call(call("exec_shell", r#"{"cmd":"rm -rf /"}"#.to_string()));
        assert!(res.is_err());
        if let Err(err) = res {
            assert_eq!(err.kind(), ErrorKind::PermissionDenied);
            assert!(err.message().contains("exec_shell"));
        }
    }

    #[test]
    fn rejects_invalid_json_arguments_before_sandbox_invocation() {
        let registry = SandboxedToolRegistry::new();
        let res = registry.execute_untrusted_call(call("calculator", "{broken-json".to_string()));
        assert!(res.is_err());
        if let Err(err) = res {
            assert_eq!(err.kind(), ErrorKind::ValidationFailed);
        }
    }

    #[test]
    fn executes_allowlisted_plugin_end_to_end() -> Result<()> {
        let wasm = wat::parse_str(include_str!("../../../tests/fixtures/echo-component.wat"))
            .map_err(|e| RustyError::new(ErrorKind::Internal, e.to_string()))?;
        let engine = getrusty_sandbox::SandboxEngine::new()?;
        let plugin = engine.load_tool_plugin(
            "echo",
            &wasm,
            getrusty_sandbox::SandboxPolicy::strict_agent_tool(),
        )?;

        let mut registry = SandboxedToolRegistry::new();
        registry.register("echo", Arc::new(plugin))?;
        assert_eq!(registry.tool_names(), vec!["echo"]);
        // Duplicate registration must not silently repoint the tool.
        let engine2 = getrusty_sandbox::SandboxEngine::new()?;
        let plugin2 = engine2.load_tool_plugin(
            "echo",
            &wasm,
            getrusty_sandbox::SandboxPolicy::strict_agent_tool(),
        )?;
        assert!(registry.register("echo", Arc::new(plugin2)).is_err());

        let output = registry
            .execute_untrusted_call(call("echo", "{\"x\":1}".to_string()))?
            .validate_with(|o| -> core::result::Result<ToolExecutionOutput, String> { Ok(o) })?;
        assert_eq!(output.get().payload_json, "{\"ok\":true}");
        assert_eq!(output.get().tool_name, "echo");
        assert!(!output.get().is_error);
        Ok(())
    }

    #[test]
    fn rejects_oversized_arguments_and_bad_call_ids() {
        let registry = SandboxedToolRegistry::new();
        let oversized = format!("\"{}\"", "a".repeat(MAX_TOOL_ARGUMENT_BYTES));
        let res = registry.execute_untrusted_call(call("calculator", oversized));
        assert!(res.is_err());
        if let Err(err) = res {
            assert_eq!(err.kind(), ErrorKind::ValidationFailed);
        }

        let bad_id = untrusted_ai_output(
            "cloud-llm",
            ToolCall {
                call_id: "bad\nid".to_string(),
                name: "calculator".to_string(),
                arguments_json: "{}".to_string(),
            },
        );
        let res = registry.execute_untrusted_call(bad_id);
        assert!(res.is_err());
        if let Err(err) = res {
            assert_eq!(err.kind(), ErrorKind::ValidationFailed);
        }
    }
}
