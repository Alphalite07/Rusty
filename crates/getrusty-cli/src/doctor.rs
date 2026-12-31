//! `cargo getrusty doctor`: toolchain, linker, cache, target-size, and
//! hardware diagnostics with actionable recommendations.
//!
//! The report is a plain serializable struct so the human-readable
//! and `--json` renderings can never disagree, and so tests can
//! assert on fields instead of scraping stdout. JSON field names are
//! stable: absent values serialize as `null`, never omitted.

use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use getrusty_ai_local::HardwareProfile;
use getrusty_core::Result;
use serde::Serialize;

use crate::util::{capture_version, dir_size, find_in_path, format_bytes, validate_workspace};

/// Fast linkers worth reporting, in preference order.
const FAST_LINKERS: [&str; 4] = ["wild", "mold", "lld", "ld.lld"];

/// Deadline for each `rustc`/`cargo --version` capture.
const VERSION_TIMEOUT: Duration = Duration::from_secs(5);

/// `target/` size above which doctor recommends cleaning, in bytes
/// (10 GiB).
const TARGET_SIZE_WARN_BYTES: u64 = 10 * 1024 * 1024 * 1024;

/// Presence (and, for the toolchain, version) of one external tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ToolInfo {
    /// Tool name as searched on `PATH` (for example `rustc`).
    pub(crate) name: String,
    /// Whether an executable with this name was found on `PATH`.
    /// Presence only: the tool is not executed to establish this.
    pub(crate) found: bool,
    /// Full path of the executable found, if any.
    pub(crate) path: Option<String>,
    /// First line of `--version` output, captured with a deadline.
    /// Only populated for `rustc`/`cargo`; linkers and `sccache` are
    /// never executed by doctor, so this stays `null` for them.
    pub(crate) version: Option<String>,
}

impl ToolInfo {
    /// Looks up `name` on `path_var`, optionally capturing its
    /// version (only ever requested for the Rust toolchain itself).
    fn probe(name: &str, path_var: Option<&OsString>, capture: bool) -> Self {
        let path = find_in_path(name, path_var);
        let version = match (&path, capture) {
            (Some(found_path), true) => capture_version(found_path, VERSION_TIMEOUT),
            _ => None,
        };
        Self {
            name: name.to_string(),
            found: path.is_some(),
            path: path.map(|p| p.display().to_string()),
            version,
        }
    }
}

/// Size accounting for the workspace `target/` directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct TargetInfo {
    /// Path of the `target/` directory (whether or not it exists).
    pub(crate) path: String,
    /// Whether `target/` exists and is a directory.
    pub(crate) exists: bool,
    /// Total regular-file bytes under `target/`; `null` when the
    /// directory does not exist. Symlinks are not followed and
    /// hardlinks are counted once (see `util::dir_size`).
    pub(crate) size_bytes: Option<u64>,
    /// Number of regular files counted; `null` when absent.
    pub(crate) file_count: Option<u64>,
    /// Entries skipped due to read errors; when non-zero,
    /// `size_bytes` is a lower bound. `null` when absent.
    pub(crate) skipped_errors: Option<u64>,
}

/// Complete doctor report. Serializes to the `--json` output as-is.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub(crate) struct DoctorReport {
    /// Canonical workspace path examined.
    pub(crate) workspace: String,
    /// `rustc` presence and version.
    pub(crate) rustc: ToolInfo,
    /// `cargo` presence and version.
    pub(crate) cargo: ToolInfo,
    /// Fast linkers found on `PATH` (presence only, never executed).
    pub(crate) linkers: Vec<ToolInfo>,
    /// `sccache` presence (never executed).
    pub(crate) sccache: ToolInfo,
    /// `target/` directory accounting.
    pub(crate) target: TargetInfo,
    /// Host hardware profile from `getrusty-ai-local` detection.
    pub(crate) hardware: HardwareProfile,
    /// Whether an accelerator was detected (heuristic; see
    /// `getrusty-ai-local` docs — detected is not the same as usable).
    pub(crate) has_gpu: bool,
    /// Actionable recommendations, possibly empty.
    pub(crate) recommendations: Vec<String>,
}

/// Builds a doctor report for `workspace`.
///
/// `path_var` is the `PATH` value to search (passed in for
/// testability; `main` supplies the process environment).
///
/// # Errors
/// If `workspace` does not exist or is not a directory.
pub(crate) fn doctor(workspace: &Path, path_var: Option<&OsString>) -> Result<DoctorReport> {
    let workspace = validate_workspace(workspace)?;

    let rustc = ToolInfo::probe("rustc", path_var, true);
    let cargo = ToolInfo::probe("cargo", path_var, true);
    let linkers: Vec<ToolInfo> = FAST_LINKERS
        .iter()
        .map(|name| ToolInfo::probe(name, path_var, false))
        .collect();
    let sccache = ToolInfo::probe("sccache", path_var, false);

    let target_path = workspace.join("target");
    let target = if target_path.is_dir() {
        let size = dir_size(&target_path);
        TargetInfo {
            path: target_path.display().to_string(),
            exists: true,
            size_bytes: Some(size.bytes),
            file_count: Some(size.files),
            skipped_errors: Some(size.skipped_errors),
        }
    } else {
        TargetInfo {
            path: target_path.display().to_string(),
            exists: false,
            size_bytes: None,
            file_count: None,
            skipped_errors: None,
        }
    };

    let hardware = HardwareProfile::detect();
    let has_gpu = hardware.has_gpu();

    let recommendations = recommendations(&rustc, &cargo, &linkers, &sccache, &target, has_gpu);

    Ok(DoctorReport {
        workspace: workspace.display().to_string(),
        rustc,
        cargo,
        linkers,
        sccache,
        target,
        hardware,
        has_gpu,
        recommendations,
    })
}

/// Derives recommendations from the probed facts. Pure and
/// deterministic so it can be unit-tested without a real toolchain.
fn recommendations(
    rustc: &ToolInfo,
    cargo: &ToolInfo,
    linkers: &[ToolInfo],
    sccache: &ToolInfo,
    target: &TargetInfo,
    has_gpu: bool,
) -> Vec<String> {
    let mut out = Vec::new();
    if !rustc.found {
        out.push(
            "rustc not found on PATH; install Rust via rustup (https://rustup.rs) \
             and ensure ~/.cargo/bin is on PATH."
                .to_string(),
        );
    } else if rustc.version.is_none() {
        out.push(format!(
            "rustc was found at {} but `rustc --version` did not answer within {}s; \
             the installation may be broken.",
            rustc.path.as_deref().unwrap_or("<unknown>"),
            VERSION_TIMEOUT.as_secs()
        ));
    }
    if !cargo.found {
        out.push(
            "cargo not found on PATH; install Rust via rustup (https://rustup.rs) \
             and ensure ~/.cargo/bin is on PATH."
                .to_string(),
        );
    }
    if !linkers.iter().any(|linker| linker.found) {
        out.push(
            "no fast linker (wild, mold, or lld) found on PATH; installing one \
             and selecting it via .cargo/config.toml can cut link times \
             substantially on large workspaces."
                .to_string(),
        );
    }
    if !sccache.found {
        out.push(
            "sccache not found on PATH; it can speed up rebuilds across \
             workspaces and CI (set RUSTC_WRAPPER=sccache)."
                .to_string(),
        );
    }
    if let Some(size) = target.size_bytes
        && size > TARGET_SIZE_WARN_BYTES
    {
        out.push(format!(
            "target/ is {} (over {}); consider `cargo clean` or cargo-sweep \
             to reclaim disk space.",
            format_bytes(size),
            format_bytes(TARGET_SIZE_WARN_BYTES)
        ));
    }
    if !has_gpu {
        out.push(
            "no GPU accelerator detected; local model inference will run on \
             CPU only (detection is heuristic — see getrusty-ai-local docs)."
                .to_string(),
        );
    }
    out
}

/// Renders the report for humans.
pub(crate) fn render_human(report: &DoctorReport) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    // Writing to a String is infallible; results are ignored
    // deliberately rather than unwrapped.
    let _ = writeln!(out, "Rusty doctor — workspace {}", report.workspace);
    let _ = writeln!(out, "{}", tool_line(&report.rustc));
    let _ = writeln!(out, "{}", tool_line(&report.cargo));

    let found_linkers: Vec<&str> = report
        .linkers
        .iter()
        .filter(|linker| linker.found)
        .map(|linker| linker.name.as_str())
        .collect();
    if found_linkers.is_empty() {
        let _ = writeln!(out, "  linkers: none of wild/mold/lld/ld.lld found");
    } else {
        let _ = writeln!(out, "  linkers: {}", found_linkers.join(", "));
    }
    let _ = writeln!(
        out,
        "  sccache: {}",
        if report.sccache.found {
            report.sccache.path.as_deref().unwrap_or("found")
        } else {
            "not found"
        }
    );

    match (report.target.exists, report.target.size_bytes) {
        (true, Some(size)) => {
            let _ = writeln!(
                out,
                "  target/: {} in {} files{}",
                format_bytes(size),
                report.target.file_count.unwrap_or(0),
                match report.target.skipped_errors {
                    Some(0) | None => String::new(),
                    Some(skipped) =>
                        format!(" ({skipped} entries unreadable; size is a lower bound)"),
                }
            );
        }
        _ => {
            let _ = writeln!(out, "  target/: does not exist yet");
        }
    }

    let hw = &report.hardware;
    let _ = writeln!(
        out,
        "  hardware: {}/{}, {} logical CPUs, SIMD [{}], accelerators [{}]",
        hw.os,
        hw.arch,
        hw.logical_cpus,
        hw.simd_features.join(", "),
        hw.accelerators
            .iter()
            .map(|kind| kind.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    );

    if report.recommendations.is_empty() {
        let _ = writeln!(out, "Recommendations: none — this setup looks healthy.");
    } else {
        let _ = writeln!(out, "Recommendations:");
        for recommendation in &report.recommendations {
            let _ = writeln!(out, "  - {recommendation}");
        }
    }
    out
}

/// One human-readable line for a toolchain probe.
fn tool_line(tool: &ToolInfo) -> String {
    match (&tool.path, &tool.version) {
        (Some(path), Some(version)) => format!("  {}: {version} ({path})", tool.name),
        (Some(path), None) => format!("  {}: found at {path} (version unknown)", tool.name),
        (None, _) => format!("  {}: not found on PATH", tool.name),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::test_support::TempDir;
    use getrusty_core::ErrorKind;

    #[test]
    fn doctor_reports_missing_target_and_serializes_stable_json() -> Result<()> {
        let temp = TempDir::new("doctor")?;
        // Empty PATH: nothing is found, nothing is executed.
        let report = doctor(temp.path(), Some(&OsString::new()))?;
        assert!(!report.rustc.found);
        assert!(!report.cargo.found);
        assert_eq!(report.linkers.len(), FAST_LINKERS.len());
        assert!(report.linkers.iter().all(|linker| !linker.found));
        assert!(!report.target.exists);
        assert_eq!(report.target.size_bytes, None);
        assert!(report.hardware.logical_cpus >= 1);
        assert!(
            report
                .recommendations
                .iter()
                .any(|r| r.contains("rustc not found"))
        );

        let json = serde_json::to_value(&report)
            .map_err(|e| getrusty_core::RustyError::new(ErrorKind::Internal, e.to_string()))?;
        // Stable field contract: keys exist even when values are null.
        for key in [
            "workspace",
            "rustc",
            "cargo",
            "linkers",
            "sccache",
            "target",
            "hardware",
            "has_gpu",
            "recommendations",
        ] {
            assert!(json.get(key).is_some(), "missing JSON key {key}");
        }
        assert_eq!(json["target"]["size_bytes"], serde_json::Value::Null);
        assert_eq!(json["rustc"]["version"], serde_json::Value::Null);
        assert!(json["hardware"]["logical_cpus"].is_number());
        Ok(())
    }

    #[test]
    fn doctor_measures_existing_target() -> Result<()> {
        let temp = TempDir::new("doctor-target")?;
        temp.write("target/debug/artifact", &"x".repeat(2048))?;
        temp.write("target/release/artifact", &"y".repeat(1024))?;
        let report = doctor(temp.path(), Some(&OsString::new()))?;
        assert!(report.target.exists);
        assert_eq!(report.target.size_bytes, Some(3072));
        assert_eq!(report.target.file_count, Some(2));
        assert_eq!(report.target.skipped_errors, Some(0));
        Ok(())
    }

    #[test]
    fn doctor_rejects_invalid_workspace() -> Result<()> {
        let temp = TempDir::new("doctor-invalid")?;
        assert!(doctor(&temp.path().join("missing"), None).is_err());
        let file = temp.write("not-a-dir", "x")?;
        assert!(doctor(&file, None).is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn doctor_finds_tools_on_path_without_executing_linkers() -> Result<()> {
        use crate::util::test_support::write_executable;
        let temp = TempDir::new("doctor-tools")?;
        let bin = temp.path().join("bin");
        std::fs::create_dir_all(&bin)
            .map_err(|e| getrusty_core::RustyError::new(ErrorKind::Internal, e.to_string()))?;
        write_executable(&bin, "rustc", "#!/bin/sh\necho 'rustc 9.9.9 (fake)'\n")?;
        write_executable(&bin, "cargo", "#!/bin/sh\necho 'cargo 9.9.9 (fake)'\n")?;
        // If doctor executed the linker, this would create a marker.
        let marker = temp.path().join("linker-was-executed");
        write_executable(
            &bin,
            "mold",
            &format!("#!/bin/sh\ntouch {}\n", marker.display()),
        )?;

        let path_var = OsString::from(bin.display().to_string());
        let report = doctor(temp.path(), Some(&path_var))?;
        assert_eq!(report.rustc.version.as_deref(), Some("rustc 9.9.9 (fake)"));
        assert_eq!(report.cargo.version.as_deref(), Some("cargo 9.9.9 (fake)"));
        let mold = report
            .linkers
            .iter()
            .find(|linker| linker.name == "mold")
            .ok_or_else(|| {
                getrusty_core::RustyError::new(ErrorKind::Internal, "mold entry missing")
            })?;
        assert!(mold.found);
        assert_eq!(mold.version, None);
        assert!(!marker.exists(), "doctor must not execute linkers");
        assert!(
            !report
                .recommendations
                .iter()
                .any(|r| r.contains("no fast linker"))
        );
        Ok(())
    }
}
