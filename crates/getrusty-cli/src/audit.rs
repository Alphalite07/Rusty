//! `cargo getrusty audit`: honest supply-chain configuration checks.
//!
//! Every check here verifies something real and mechanically
//! decidable from the workspace files. In particular the
//! dependency publish-age cooldown check distinguishes the real
//! cargo key, `[registry] global-min-publish-age` (verified
//! recognised by cargo 1.100.1), from the plausible-looking but
//! unrecognised `min-publish-age`, which cargo ignores: claiming
//! the latter would be false protection, so audit calls it out.
//!
//! The `deny.toml` / `Cargo.toml` inspection is a deliberately small
//! line-oriented scan (sections and `key = value` pairs, comments
//! stripped), not a full TOML parser: it answers "is the policy
//! declared?" without adding a parser dependency. It does not
//! validate TOML well-formedness — `cargo deny check` remains the
//! authority, which is why audit also checks that `cargo-deny` is
//! installed.

use std::ffi::OsString;
use std::path::Path;

use getrusty_core::Result;

use crate::util::{find_in_path, validate_workspace};

/// Maximum number of offending member names listed in one check
/// detail before summarising the rest as "+N more".
const MAX_LISTED_NAMES: usize = 10;

/// Outcome of a single audit check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CheckStatus {
    /// The check passed.
    Pass,
    /// Something is missing or questionable but not definitively
    /// broken (for example `cargo-deny` not installed).
    Warn,
    /// A required protection is absent or contradicted.
    Fail,
}

impl CheckStatus {
    /// Uppercase label for rendering (`PASS`/`WARN`/`FAIL`).
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }
}

/// One audit check result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuditCheck {
    /// Short check name.
    pub(crate) name: String,
    /// Pass/warn/fail outcome.
    pub(crate) status: CheckStatus,
    /// Human-readable explanation, including what to fix.
    pub(crate) detail: String,
}

impl AuditCheck {
    fn new(name: &str, status: CheckStatus, detail: impl Into<String>) -> Self {
        Self {
            name: name.to_string(),
            status,
            detail: detail.into(),
        }
    }
}

/// Complete audit report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuditReport {
    /// Canonical workspace path examined.
    pub(crate) workspace: String,
    /// Individual check results, in a stable order.
    pub(crate) checks: Vec<AuditCheck>,
}

impl AuditReport {
    /// Number of checks with the given status.
    pub(crate) fn count(&self, status: CheckStatus) -> usize {
        self.checks
            .iter()
            .filter(|check| check.status == status)
            .count()
    }

    /// Process exit code for this report.
    ///
    /// Non-strict mode is report-only: exit 0 even when checks warn
    /// or fail, so the command can be run informationally. Strict
    /// mode (for CI) exits 1 if any check warns or fails.
    pub(crate) fn exit_code(&self, strict: bool) -> u8 {
        u8::from(strict && (self.count(CheckStatus::Warn) > 0 || self.count(CheckStatus::Fail) > 0))
    }
}

/// Runs all audit checks against `workspace`.
///
/// `path_var` is the `PATH` value searched for `cargo-deny` (passed
/// in for testability).
///
/// # Errors
/// If `workspace` does not exist or is not a directory. Individual
/// check failures are reported in the report, not as errors.
pub(crate) fn audit(workspace: &Path, path_var: Option<&OsString>) -> Result<AuditReport> {
    let workspace = validate_workspace(workspace)?;
    let mut checks = Vec::new();

    check_deny_toml(&workspace, &mut checks);
    check_cargo_lock(&workspace, &mut checks);
    check_member_publish(&workspace, &mut checks);
    check_cargo_deny_installed(path_var, &mut checks);
    check_cargo_config(&workspace, &mut checks);

    Ok(AuditReport {
        workspace: workspace.display().to_string(),
        checks,
    })
}

/// Checks `deny.toml` exists and declares the core policies:
/// yanked-crate denial, a licence allowlist, crate bans, and
/// unknown-registry denial.
fn check_deny_toml(workspace: &Path, checks: &mut Vec<AuditCheck>) {
    let deny_path = workspace.join("deny.toml");
    let Ok(contents) = std::fs::read_to_string(&deny_path) else {
        checks.push(AuditCheck::new(
            "deny.toml present",
            CheckStatus::Fail,
            "deny.toml not found; there is no declared supply-chain policy. \
             Add one and run `cargo deny check` in CI.",
        ));
        return;
    };
    checks.push(AuditCheck::new(
        "deny.toml present",
        CheckStatus::Pass,
        "deny.toml exists",
    ));

    checks.push(policy_check(
        &contents,
        "advisories",
        "yanked",
        "\"deny\"",
        "yanked crates denied",
        "deny.toml does not set `yanked = \"deny\"` under [advisories]; \
         yanked crate versions could enter the graph unnoticed.",
    ));
    checks.push(section_key_check(
        &contents,
        "licenses",
        "allow",
        "licence allowlist declared",
        "deny.toml has no `allow = [...]` under [licenses]; licences are \
         not constrained to a reviewed allowlist.",
    ));
    checks.push(section_key_check(
        &contents,
        "bans",
        "deny",
        "crate bans declared",
        "deny.toml has no `deny = [...]` under [bans]; no crates are \
         explicitly banned.",
    ));
    checks.push(policy_check(
        &contents,
        "sources",
        "unknown-registry",
        "\"deny\"",
        "unknown registries denied",
        "deny.toml does not set `unknown-registry = \"deny\"` under \
         [sources]; dependencies could come from unreviewed registries.",
    ));
}

/// Checks `Cargo.lock` exists (reproducible, reviewable resolution).
fn check_cargo_lock(workspace: &Path, checks: &mut Vec<AuditCheck>) {
    if workspace.join("Cargo.lock").is_file() {
        checks.push(AuditCheck::new(
            "Cargo.lock present",
            CheckStatus::Pass,
            "Cargo.lock exists; dependency resolution is pinned and reviewable",
        ));
    } else {
        checks.push(AuditCheck::new(
            "Cargo.lock present",
            CheckStatus::Warn,
            "Cargo.lock not found; builds are not reproducible and \
             dependency changes are not reviewable in version control.",
        ));
    }
}

/// Ensures library packages use the publishable `getrusty-*` family
/// and test/fuzz packages remain explicitly unpublished.
fn check_member_publish(workspace: &Path, checks: &mut Vec<AuditCheck>) {
    let crates_dir = workspace.join("crates");
    let Ok(entries) = std::fs::read_dir(&crates_dir) else {
        checks.push(AuditCheck::new(
            "members publish = false",
            CheckStatus::Warn,
            "no crates/ directory found; member publish settings were not checked",
        ));
        return;
    };

    let mut member_names: Vec<String> = Vec::new();
    let mut offenders: Vec<String> = Vec::new();
    let mut unreadable: Vec<String> = Vec::new();
    for entry in entries.flatten() {
        let manifest = entry.path().join("Cargo.toml");
        if !manifest.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        member_names.push(name.clone());
        match std::fs::read_to_string(&manifest) {
            Ok(contents) => {
                let package_name =
                    section_pairs(&contents, "package")
                        .iter()
                        .find_map(|(key, value)| {
                            (*key == "name")
                                .then(|| value.trim().trim_matches('"').trim_matches('\''))
                        });
                let publishable_name =
                    package_name.is_some_and(|name| name.starts_with("getrusty"));
                let explicitly_unpublished =
                    section_has_value(&contents, "package", "publish", "false");
                if !publishable_name || explicitly_unpublished {
                    offenders.push(name);
                }
            }
            Err(_) => unreadable.push(name),
        }
    }
    // The QA suite and fuzz package are not under crates/, but
    // they must be just as unpublishable.
    for extra in ["tests/workspace-suite/Cargo.toml", "fuzz/Cargo.toml"] {
        let manifest = workspace.join(extra);
        if !manifest.is_file() {
            continue;
        }
        member_names.push(extra.to_string());
        match std::fs::read_to_string(&manifest) {
            Ok(contents) => {
                if !section_has_value(&contents, "package", "publish", "false") {
                    offenders.push(extra.to_string());
                }
            }
            Err(_) => unreadable.push(extra.to_string()),
        }
    }
    member_names.sort();
    offenders.sort();
    unreadable.sort();

    if member_names.is_empty() {
        checks.push(AuditCheck::new(
            "members publish = false",
            CheckStatus::Warn,
            "crates/ contains no member manifests; nothing was checked",
        ));
    } else if offenders.is_empty() && unreadable.is_empty() {
        checks.push(AuditCheck::new(
            "members publish = false",
            CheckStatus::Pass,
            format!(
                "all {} library member(s) use the getrusty-* family; unpublished-only extras are checked separately",
                member_names.len()
            ),
        ));
    } else {
        use std::fmt::Write as _;
        let mut detail = String::new();
        if !offenders.is_empty() {
            let _ = write!(
                detail,
                "library member(s) not using a publishable `getrusty-*` name or explicitly marked unpublished: {}. ",
                list_names(&offenders)
            );
        }
        if !unreadable.is_empty() {
            let _ = write!(
                detail,
                "manifest(s) that could not be read: {}.",
                list_names(&unreadable)
            );
        }
        checks.push(AuditCheck::new(
            "members publish = false",
            CheckStatus::Fail,
            detail.trim().to_string(),
        ));
    }
}

/// Checks `cargo-deny` is installed so the declared policy can
/// actually be enforced. Presence only; it is not executed.
fn check_cargo_deny_installed(path_var: Option<&OsString>, checks: &mut Vec<AuditCheck>) {
    match find_in_path("cargo-deny", path_var) {
        Some(path) => checks.push(AuditCheck::new(
            "cargo-deny installed",
            CheckStatus::Pass,
            format!("cargo-deny found at {}", path.display()),
        )),
        None => checks.push(AuditCheck::new(
            "cargo-deny installed",
            CheckStatus::Warn,
            "cargo-deny not found on PATH; the deny.toml policy cannot be \
             enforced locally. Install with `cargo install cargo-deny`.",
        )),
    }
}

/// Inspects `.cargo/config.toml` for the dependency publish-age
/// cooldown and for source/registry overrides.
///
/// `[registry] global-min-publish-age` is a real cargo key
/// (verified on cargo 1.100.1): it delays newly resolved
/// dependency versions until they have been published for the
/// configured age. The similarly named `min-publish-age` (in any
/// section) is **not** recognised by cargo and provides no
/// protection, so it is called out explicitly. Source replacement
/// / alternative registries are flagged for human review, since
/// they redirect where dependencies come from.
fn check_cargo_config(workspace: &Path, checks: &mut Vec<AuditCheck>) {
    let config_path = workspace.join(".cargo").join("config.toml");
    let contents = std::fs::read_to_string(&config_path).unwrap_or_default();

    let has_real_cooldown = section_has_key(&contents, "registry", "global-min-publish-age");
    let has_fake_cooldown = contents.lines().map(strip_comment).any(|line| {
        let line = line.trim_start();
        line.starts_with("min-publish-age")
    });
    if has_fake_cooldown {
        checks.push(AuditCheck::new(
            "dependency publish-age cooldown",
            CheckStatus::Warn,
            ".cargo/config.toml declares `min-publish-age`, which cargo does not recognise — it provides no protection. Use `[registry] global-min-publish-age = \"7 days\"` instead.",
        ));
    } else if has_real_cooldown {
        checks.push(AuditCheck::new(
            "dependency publish-age cooldown",
            CheckStatus::Pass,
            "[registry] global-min-publish-age is declared in .cargo/config.toml",
        ));
    } else {
        checks.push(AuditCheck::new(
            "dependency publish-age cooldown",
            CheckStatus::Warn,
            "no `[registry] global-min-publish-age` cooldown in .cargo/config.toml; newly resolved dependency versions are adopted immediately",
        ));
    }

    if has_section(&contents, "source") || has_section(&contents, "registries") {
        checks.push(AuditCheck::new(
            ".cargo/config.toml overrides",
            CheckStatus::Warn,
            ".cargo/config.toml declares [source]/[registries] overrides; verify dependencies still come only from reviewed registries",
        ));
    } else {
        checks.push(AuditCheck::new(
            ".cargo/config.toml overrides",
            CheckStatus::Pass,
            "no [source]/[registries] overrides in .cargo/config.toml",
        ));
    }
}

/// Builds a check for `key = expected` inside `[section]`.
fn policy_check(
    contents: &str,
    section: &str,
    key: &str,
    expected: &str,
    name: &str,
    failure_detail: &str,
) -> AuditCheck {
    if section_has_value(contents, section, key, expected) {
        AuditCheck::new(
            name,
            CheckStatus::Pass,
            format!("[{section}] {key} = {expected}"),
        )
    } else {
        AuditCheck::new(name, CheckStatus::Warn, failure_detail.to_string())
    }
}

/// Builds a check for the mere presence of `key = ...` in `[section]`
/// (used for list-valued policies like licence allowlists).
fn section_key_check(
    contents: &str,
    section: &str,
    key: &str,
    name: &str,
    failure_detail: &str,
) -> AuditCheck {
    if section_has_key(contents, section, key) {
        AuditCheck::new(
            name,
            CheckStatus::Pass,
            format!("[{section}] {key} is declared"),
        )
    } else {
        AuditCheck::new(name, CheckStatus::Warn, failure_detail.to_string())
    }
}

/// Strips a `#` comment from a TOML line. Deliberately naive about
/// `#` inside strings: acceptable for the policy keys scanned here,
/// whose values never contain `#`.
fn strip_comment(line: &str) -> &str {
    line.split('#').next().unwrap_or(line)
}

/// Returns the section name if `line` is a `[section]` header
/// (including dotted names like `[source.crates-io]`).
fn section_header(line: &str) -> Option<String> {
    let trimmed = strip_comment(line).trim();
    let inner = trimmed.strip_prefix('[')?.strip_suffix(']')?;
    Some(inner.trim().to_string())
}

/// Whether `contents` declares `[section]` or a `[section.*]`
/// sub-table.
fn has_section(contents: &str, section: &str) -> bool {
    contents.lines().filter_map(section_header).any(|header| {
        header == section
            || header
                .strip_prefix(section)
                .is_some_and(|rest| rest.starts_with('.'))
    })
}

/// Iterates `(key, value)` pairs declared directly under `[section]`,
/// with comments stripped and surrounding whitespace trimmed.
fn section_pairs<'a>(contents: &'a str, section: &'a str) -> Vec<(&'a str, &'a str)> {
    let mut pairs = Vec::new();
    let mut in_section = false;
    for line in contents.lines() {
        if let Some(header) = section_header(line) {
            in_section = header == section;
            continue;
        }
        if !in_section {
            continue;
        }
        let line = strip_comment(line).trim();
        if let Some((key, value)) = line.split_once('=') {
            pairs.push((key.trim(), value.trim()));
        }
    }
    pairs
}

/// Whether `[section]` declares `key` with exactly `expected` value
/// (whitespace-insensitive around the value itself).
fn section_has_value(contents: &str, section: &str, key: &str, expected: &str) -> bool {
    section_pairs(contents, section)
        .iter()
        .any(|(k, v)| *k == key && *v == expected)
}

/// Whether `[section]` declares `key` with any value.
fn section_has_key(contents: &str, section: &str, key: &str) -> bool {
    section_pairs(contents, section)
        .iter()
        .any(|(k, _)| *k == key)
}

/// Joins names for display, bounded to [`MAX_LISTED_NAMES`].
fn list_names(names: &[String]) -> String {
    if names.len() <= MAX_LISTED_NAMES {
        names.join(", ")
    } else {
        format!(
            "{} (+{} more)",
            names[..MAX_LISTED_NAMES].join(", "),
            names.len() - MAX_LISTED_NAMES
        )
    }
}

/// Renders the report for humans.
pub(crate) fn render_human(report: &AuditReport, strict: bool) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "Rusty audit — workspace {}", report.workspace);
    for check in &report.checks {
        let _ = writeln!(
            out,
            "  [{}] {}: {}",
            check.status.label(),
            check.name,
            check.detail
        );
    }
    let _ = writeln!(
        out,
        "Summary: {} passed, {} warnings, {} failed{}",
        report.count(CheckStatus::Pass),
        report.count(CheckStatus::Warn),
        report.count(CheckStatus::Fail),
        if strict { " (strict mode)" } else { "" }
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::test_support::TempDir;
    use getrusty_core::Result;

    const GOOD_DENY: &str = "\
[advisories]
yanked = \"deny\"

[licenses]
allow = [\"MIT\", \"Apache-2.0\"]

[bans]
deny = [{ crate = \"async-std\" }]

[sources]
unknown-registry = \"deny\"
";

    /// Builds a workspace fixture that passes every check, given a
    /// PATH containing a fake cargo-deny.
    fn good_workspace(temp: &TempDir) -> Result<OsString> {
        temp.write("deny.toml", GOOD_DENY)?;
        temp.write("Cargo.lock", "# lock\n")?;
        temp.write(
            ".cargo/config.toml",
            "[registry]\nglobal-min-publish-age = \"7 days\"\n",
        )?;
        temp.write(
            "crates/alpha/Cargo.toml",
            "[package]\nname = \"getrusty-alpha\"\n",
        )?;
        temp.write(
            "crates/beta/Cargo.toml",
            "[package]\nname = \"getrusty-beta\"\n",
        )?;
        let bin = temp.path().join("bin");
        std::fs::create_dir_all(&bin).map_err(|e| {
            getrusty_core::RustyError::new(getrusty_core::ErrorKind::Internal, e.to_string())
        })?;
        #[cfg(unix)]
        crate::util::test_support::write_executable(&bin, "cargo-deny", "#!/bin/sh\nexit 0\n")?;
        #[cfg(windows)]
        crate::util::test_support::write_executable(
            &bin,
            "cargo-deny",
            "@echo off\r\nexit /b 0\r\n",
        )?;
        Ok(OsString::from(bin.display().to_string()))
    }

    #[test]
    fn good_workspace_passes_all_checks() -> Result<()> {
        let temp = TempDir::new("audit-good")?;
        let path_var = good_workspace(&temp)?;
        let report = audit(temp.path(), Some(&path_var))?;
        assert_eq!(report.count(CheckStatus::Fail), 0, "{:?}", report.checks);
        #[cfg(any(unix, windows))]
        assert_eq!(report.count(CheckStatus::Warn), 0, "{:?}", report.checks);
        #[cfg(any(unix, windows))]
        assert_eq!(report.exit_code(true), 0);
        assert_eq!(report.exit_code(false), 0);
        Ok(())
    }

    #[test]
    fn missing_deny_toml_fails_and_strict_exit_code() -> Result<()> {
        let temp = TempDir::new("audit-nodeny")?;
        temp.write("Cargo.lock", "# lock\n")?;
        let report = audit(temp.path(), Some(&OsString::new()))?;
        assert!(report.count(CheckStatus::Fail) >= 1);
        // Non-strict is report-only; strict fails on WARN/FAIL.
        assert_eq!(report.exit_code(false), 0);
        assert_eq!(report.exit_code(true), 1);
        Ok(())
    }

    #[test]
    fn weak_deny_toml_warns_per_missing_policy() -> Result<()> {
        let temp = TempDir::new("audit-weakdeny")?;
        // yanked only "warn", no licences/bans/sources policies.
        temp.write("deny.toml", "[advisories]\nyanked = \"warn\"\n")?;
        temp.write("Cargo.lock", "# lock\n")?;
        let report = audit(temp.path(), Some(&OsString::new()))?;
        let warned: Vec<&str> = report
            .checks
            .iter()
            .filter(|check| check.status == CheckStatus::Warn)
            .map(|check| check.name.as_str())
            .collect();
        assert!(warned.contains(&"yanked crates denied"), "{warned:?}");
        assert!(warned.contains(&"licence allowlist declared"), "{warned:?}");
        assert!(warned.contains(&"crate bans declared"), "{warned:?}");
        assert!(warned.contains(&"unknown registries denied"), "{warned:?}");
        Ok(())
    }

    #[test]
    fn member_without_publish_false_fails() -> Result<()> {
        let temp = TempDir::new("audit-publish")?;
        let path_var = good_workspace(&temp)?;
        temp.write(
            "crates/gamma/Cargo.toml",
            "[package]\nname = \"gamma\"\n\n[dependencies]\npublish = false\n",
        )?;
        let report = audit(temp.path(), Some(&path_var))?;
        let check = report
            .checks
            .iter()
            .find(|check| check.name == "members publish = false")
            .ok_or_else(|| {
                getrusty_core::RustyError::new(getrusty_core::ErrorKind::Internal, "check missing")
            })?;
        // `publish = false` under [dependencies] must not count.
        assert_eq!(check.status, CheckStatus::Fail);
        assert!(check.detail.contains("gamma"), "{}", check.detail);
        Ok(())
    }

    #[test]
    fn suite_and_fuzz_manifests_without_publish_false_fail() -> Result<()> {
        let temp = TempDir::new("audit-publish-extra")?;
        let path_var = good_workspace(&temp)?;
        temp.write(
            "tests/workspace-suite/Cargo.toml",
            "[package]\nname = \"suite\"\n",
        )?;
        temp.write("fuzz/Cargo.toml", "[package]\nname = \"fuzz\"\n")?;
        let report = audit(temp.path(), Some(&path_var))?;
        let check = report
            .checks
            .iter()
            .find(|check| check.name == "members publish = false")
            .ok_or_else(|| {
                getrusty_core::RustyError::new(getrusty_core::ErrorKind::Internal, "check missing")
            })?;
        assert_eq!(check.status, CheckStatus::Fail);
        assert!(
            check.detail.contains("tests/workspace-suite/Cargo.toml"),
            "{}",
            check.detail
        );
        assert!(check.detail.contains("fuzz/Cargo.toml"), "{}", check.detail);
        Ok(())
    }

    #[test]
    fn min_publish_age_config_is_called_out_as_false_protection() -> Result<()> {
        let temp = TempDir::new("audit-minage")?;
        let path_var = good_workspace(&temp)?;
        temp.write(
            ".cargo/config.toml",
            "[registry]\nmin-publish-age = \"7d\"\n",
        )?;
        let report = audit(temp.path(), Some(&path_var))?;
        let check = report
            .checks
            .iter()
            .find(|check| check.name == "dependency publish-age cooldown")
            .ok_or_else(|| {
                getrusty_core::RustyError::new(getrusty_core::ErrorKind::Internal, "check missing")
            })?;
        assert_eq!(check.status, CheckStatus::Warn);
        assert!(check.detail.contains("min-publish-age"), "{}", check.detail);
        assert!(
            check.detail.contains("does not recognise"),
            "{}",
            check.detail
        );
        assert!(
            check.detail.contains("global-min-publish-age"),
            "{}",
            check.detail
        );
        Ok(())
    }

    #[test]
    fn missing_cargo_lock_and_cargo_deny_warn() -> Result<()> {
        let temp = TempDir::new("audit-warns")?;
        temp.write("deny.toml", GOOD_DENY)?;
        let report = audit(temp.path(), Some(&OsString::new()))?;
        let warned: Vec<&str> = report
            .checks
            .iter()
            .filter(|check| check.status == CheckStatus::Warn)
            .map(|check| check.name.as_str())
            .collect();
        assert!(warned.contains(&"Cargo.lock present"), "{warned:?}");
        assert!(warned.contains(&"cargo-deny installed"), "{warned:?}");
        assert_eq!(report.exit_code(true), 1);
        assert_eq!(report.exit_code(false), 0);
        Ok(())
    }

    #[test]
    fn audit_rejects_invalid_workspace() -> Result<()> {
        let temp = TempDir::new("audit-invalid")?;
        assert!(audit(&temp.path().join("missing"), None).is_err());
        Ok(())
    }

    #[test]
    fn section_scan_ignores_comments_and_other_sections() {
        let contents = "\
# yanked = \"deny\"
[advisories]
# yanked = \"deny\"
yanked = \"warn\" # not deny

[other]
yanked = \"deny\"
";
        assert!(!section_has_value(
            contents,
            "advisories",
            "yanked",
            "\"deny\""
        ));
        assert!(section_has_value(contents, "other", "yanked", "\"deny\""));
        assert!(has_section("[source.crates-io]\n", "source"));
        assert!(!has_section("[sources]\n", "source"));
    }
}
