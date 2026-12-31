//! `cargo-getrusty`: developer diagnostics, supply-chain audit, and AI
//! cassette evaluation for Rusty workspaces.
//!
//! Invocation shapes — all equivalent:
//! - `cargo getrusty doctor` (cargo runs `cargo-getrusty` with `getrusty` as
//!   the first argument; that leading `rusty` is stripped)
//! - `cargo-getrusty doctor` (direct)
//! - `cargo-getrusty rusty doctor` (explicit, also accepted)
//!
//! `--help` and `--version` work in every shape. Exit codes: `0` on
//! success, `1` on a runtime failure (invalid workspace/cassette, or
//! `audit --strict` with warnings/failures), `2` on a usage error
//! (clap's convention). Errors go to stderr; reports go to stdout.

#![forbid(unsafe_code)]

mod audit;
mod doctor;
mod eval;
mod util;

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use getrusty_core::{ErrorKind, Result, RustyError};

/// Developer diagnostics, supply-chain audit, and AI cassette
/// evaluation for Rusty.
///
/// Run as `cargo rusty <command>` or directly as
/// `cargo-getrusty <command>`.
#[derive(Debug, Parser)]
#[command(
    name = "cargo-getrusty",
    bin_name = "cargo rusty",
    version,
    about,
    long_about = None
)]
struct Cli {
    /// Subcommand to run.
    #[command(subcommand)]
    command: Command,
}

/// Available subcommands.
#[derive(Debug, Subcommand)]
enum Command {
    /// Report toolchain, linker, cache, target-size, and hardware
    /// diagnostics with recommendations.
    Doctor {
        /// Workspace directory to examine.
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
        /// Emit the report as JSON with stable field names.
        #[arg(long)]
        json: bool,
    },
    /// Check supply-chain configuration (deny.toml policy, lockfile,
    /// member publish settings, cargo-deny availability, cargo
    /// config overrides).
    Audit {
        /// Workspace directory to examine.
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
        /// Exit non-zero if any check warns or fails (for CI).
        /// Without this flag audit is report-only and exits 0 unless
        /// the workspace itself is invalid.
        #[arg(long)]
        strict: bool,
    },
    /// Validate an AI cassette file and summarise its contents.
    Eval {
        /// Path to the cassette JSON file (max 16 MiB).
        #[arg(long)]
        cassette: PathBuf,
    },
}

/// Normalises argv for clap: when cargo dispatches to a
/// `cargo-<name>` binary it passes `<name>` as the first argument,
/// so a leading `rusty` token is dropped. No subcommand is named
/// `rusty`, so this cannot eat a real argument; it also makes
/// `cargo-getrusty rusty doctor` work for humans who type the cargo
/// form at the binary directly.
fn normalize_args<I>(args: I) -> Vec<OsString>
where
    I: IntoIterator<Item = OsString>,
{
    let mut args: Vec<OsString> = args.into_iter().collect();
    if args.len() > 1 && args[1] == "rusty" {
        args.remove(1);
    }
    args
}

/// Parses CLI arguments from any invocation shape. Split from
/// `main` so every shape is unit-testable without spawning the
/// binary.
fn parse_args<I>(args: I) -> std::result::Result<Cli, clap::Error>
where
    I: IntoIterator<Item = OsString>,
{
    Cli::try_parse_from(normalize_args(args))
}

/// Runs the parsed command, printing its report to stdout and
/// returning the process exit code.
fn run(cli: Cli) -> Result<ExitCode> {
    let path_var = std::env::var_os("PATH");
    match cli.command {
        Command::Doctor { workspace, json } => {
            let report = doctor::doctor(&workspace, path_var.as_ref())?;
            if json {
                let rendered = serde_json::to_string_pretty(&report).map_err(|err| {
                    RustyError::new(
                        ErrorKind::Internal,
                        format!("failed to serialize doctor report: {err}"),
                    )
                    .with_source(err)
                })?;
                println!("{rendered}");
            } else {
                print!("{}", doctor::render_human(&report));
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Audit { workspace, strict } => {
            let report = audit::audit(&workspace, path_var.as_ref())?;
            print!("{}", audit::render_human(&report, strict));
            Ok(ExitCode::from(report.exit_code(strict)))
        }
        Command::Eval { cassette } => {
            let summary = eval::eval_cassette(&cassette)?;
            print!("{}", eval::render_human(&cassette, &summary));
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn main() -> ExitCode {
    let cli = match parse_args(std::env::args_os()) {
        Ok(cli) => cli,
        Err(err) => {
            // clap renders help/version to stdout and usage errors
            // to stderr, with the conventional exit codes (0 for
            // help/version, 2 for usage errors).
            let _ = err.print();
            return ExitCode::from(u8::try_from(err.exit_code()).unwrap_or(2));
        }
    };
    match run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::error::ErrorKind as ClapErrorKind;

    fn parse(argv: &[&str]) -> std::result::Result<Cli, clap::Error> {
        parse_args(argv.iter().map(OsString::from))
    }

    #[test]
    fn all_invocation_shapes_parse_doctor() -> Result<()> {
        for argv in [
            vec!["cargo-getrusty", "doctor"],
            vec!["cargo-getrusty", "rusty", "doctor"],
            // As cargo actually invokes it: argv[0] is the binary
            // path, argv[1] is the subcommand name.
            vec!["/home/user/.cargo/bin/cargo-getrusty", "rusty", "doctor"],
        ] {
            let cli = parse(&argv)
                .map_err(|err| RustyError::new(ErrorKind::Internal, format!("{argv:?}: {err}")))?;
            assert!(
                matches!(cli.command, Command::Doctor { json: false, .. }),
                "{argv:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn doctor_flags_parse_in_cargo_shape() -> Result<()> {
        let cli = parse(&[
            "cargo-getrusty",
            "rusty",
            "doctor",
            "--workspace",
            "some/dir",
            "--json",
        ])
        .map_err(|err| RustyError::new(ErrorKind::Internal, err.to_string()))?;
        match cli.command {
            Command::Doctor { workspace, json } => {
                assert_eq!(workspace, PathBuf::from("some/dir"));
                assert!(json);
            }
            other => {
                return Err(RustyError::new(
                    ErrorKind::Internal,
                    format!("expected doctor, got {other:?}"),
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn audit_and_eval_parse() -> Result<()> {
        let cli = parse(&["cargo-getrusty", "rusty", "audit", "--strict"])
            .map_err(|err| RustyError::new(ErrorKind::Internal, err.to_string()))?;
        assert!(matches!(cli.command, Command::Audit { strict: true, .. }));

        let cli = parse(&["cargo-getrusty", "eval", "--cassette", "tape.json"])
            .map_err(|err| RustyError::new(ErrorKind::Internal, err.to_string()))?;
        match cli.command {
            Command::Eval { cassette } => {
                assert_eq!(cassette, PathBuf::from("tape.json"));
            }
            other => {
                return Err(RustyError::new(
                    ErrorKind::Internal,
                    format!("expected eval, got {other:?}"),
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn help_and_version_work_in_every_shape() {
        for argv in [
            vec!["cargo-getrusty", "--help"],
            vec!["cargo-getrusty", "rusty", "--help"],
            vec!["cargo-getrusty", "doctor", "--help"],
            vec!["cargo-getrusty", "rusty", "doctor", "--help"],
        ] {
            let err = parse(&argv).err();
            assert!(
                matches!(
                    err.as_ref().map(clap::Error::kind),
                    Some(ClapErrorKind::DisplayHelp)
                ),
                "{argv:?} should display help, got {err:?}"
            );
        }
        for argv in [
            vec!["cargo-getrusty", "--version"],
            vec!["cargo-getrusty", "rusty", "--version"],
            vec!["cargo-getrusty", "-V"],
            vec!["cargo-getrusty", "rusty", "-V"],
        ] {
            let err = parse(&argv).err();
            assert!(
                matches!(
                    err.as_ref().map(clap::Error::kind),
                    Some(ClapErrorKind::DisplayVersion)
                ),
                "{argv:?} should display version, got {err:?}"
            );
        }
    }

    #[test]
    fn usage_errors_are_errors_not_panics() {
        // No subcommand at all.
        assert!(parse(&["cargo-getrusty"]).is_err());
        // Cargo shape with no subcommand after the stripped token.
        assert!(parse(&["cargo-getrusty", "rusty"]).is_err());
        // Unknown subcommand.
        assert!(parse(&["cargo-getrusty", "rusty", "frobnicate"]).is_err());
        // eval without its required --cassette.
        assert!(parse(&["cargo-getrusty", "eval"]).is_err());
        // Unknown flag.
        assert!(parse(&["cargo-getrusty", "doctor", "--nope"]).is_err());
    }

    #[test]
    fn workspace_defaults_to_current_dir() -> Result<()> {
        let cli = parse(&["cargo-getrusty", "audit"])
            .map_err(|err| RustyError::new(ErrorKind::Internal, err.to_string()))?;
        match cli.command {
            Command::Audit { workspace, strict } => {
                assert_eq!(workspace, PathBuf::from("."));
                assert!(!strict);
            }
            other => {
                return Err(RustyError::new(
                    ErrorKind::Internal,
                    format!("expected audit, got {other:?}"),
                ));
            }
        }
        Ok(())
    }
}
