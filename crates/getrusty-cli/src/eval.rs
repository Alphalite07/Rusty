//! `cargo getrusty eval --cassette <path>`: validate an AI cassette
//! and summarise its contents.
//!
//! Validation is delegated to [`Cassette::from_json`], which checks
//! the schema version and entry integrity (each entry stored under
//! its own SHA-256 request fingerprint). This module adds the
//! file-level guardrails around it: the file size is capped before
//! reading, and the read itself is bounded so a file that grows
//! between the metadata check and the read still cannot blow up
//! memory. Summary counts saturate instead of overflowing, and
//! provider/model listings are bounded for display.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;

use getrusty_ai::{Cassette, FinishReason};
use getrusty_core::{ErrorKind, Result, RustyError};

/// Maximum cassette file size accepted (16 MiB). Cassettes are test
/// artifacts; anything larger is almost certainly a mistake or an
/// attempt to make the tool allocate unbounded memory.
pub(crate) const MAX_CASSETTE_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum provider/model names listed before "+N more".
const MAX_LISTED_NAMES: usize = 20;

/// Summary of a validated cassette.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EvalSummary {
    /// Cassette schema version.
    pub(crate) schema_version: u32,
    /// Number of recorded entries.
    pub(crate) entries: u64,
    /// Distinct provider ids, sorted.
    pub(crate) providers: Vec<String>,
    /// Distinct model ids, sorted.
    pub(crate) models: Vec<String>,
    /// Total recorded tool calls across all entries (saturating).
    pub(crate) tool_calls: u64,
    /// Entries that carry usage metrics.
    pub(crate) entries_with_usage: u64,
    /// Total input tokens over entries with usage (saturating).
    pub(crate) input_tokens: u64,
    /// Total output tokens over entries with usage (saturating).
    pub(crate) output_tokens: u64,
    /// Entry counts by finish reason label, sorted by label.
    pub(crate) finish_reasons: BTreeMap<String, u64>,
}

impl EvalSummary {
    /// Total tokens (input + output, saturating).
    pub(crate) const fn total_tokens(&self) -> u64 {
        self.input_tokens.saturating_add(self.output_tokens)
    }
}

/// Reads, validates, and summarises the cassette at `path`.
///
/// # Errors
/// [`ErrorKind::InvalidInput`] if the path is not a regular file,
/// exceeds [`MAX_CASSETTE_BYTES`], is not valid UTF-8, or fails
/// cassette schema/integrity validation.
pub(crate) fn eval_cassette(path: &Path) -> Result<EvalSummary> {
    let contents = read_cassette_file(path)?;
    let cassette = Cassette::from_json(&contents)?;
    Ok(summarise(&cassette))
}

/// Reads a cassette file with a hard size cap.
///
/// The metadata length is checked first so an oversized file is
/// rejected without reading it; the subsequent read is additionally
/// bounded with `take(cap + 1)` so a file growing concurrently (or
/// a special file reporting a bogus length) is still caught.
fn read_cassette_file(path: &Path) -> Result<String> {
    let metadata = std::fs::metadata(path).map_err(|err| {
        RustyError::new(
            ErrorKind::InvalidInput,
            format!("cassette '{}' cannot be accessed: {err}", path.display()),
        )
        .with_source(err)
    })?;
    if !metadata.is_file() {
        return Err(RustyError::new(
            ErrorKind::InvalidInput,
            format!("cassette '{}' is not a regular file", path.display()),
        ));
    }
    if metadata.len() > MAX_CASSETTE_BYTES {
        return Err(RustyError::new(
            ErrorKind::InvalidInput,
            format!(
                "cassette '{}' is {} bytes; maximum accepted is {} bytes",
                path.display(),
                metadata.len(),
                MAX_CASSETTE_BYTES
            ),
        ));
    }

    let file = std::fs::File::open(path).map_err(|err| {
        RustyError::new(
            ErrorKind::InvalidInput,
            format!("cassette '{}' cannot be opened: {err}", path.display()),
        )
        .with_source(err)
    })?;
    let mut bytes = Vec::new();
    file.take(MAX_CASSETTE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| {
            RustyError::new(
                ErrorKind::InvalidInput,
                format!("cassette '{}' cannot be read: {err}", path.display()),
            )
            .with_source(err)
        })?;
    if bytes.len() as u64 > MAX_CASSETTE_BYTES {
        return Err(RustyError::new(
            ErrorKind::InvalidInput,
            format!(
                "cassette '{}' exceeds the {}-byte maximum",
                path.display(),
                MAX_CASSETTE_BYTES
            ),
        ));
    }
    String::from_utf8(bytes).map_err(|err| {
        RustyError::new(
            ErrorKind::InvalidInput,
            format!("cassette '{}' is not valid UTF-8: {err}", path.display()),
        )
        .with_source(err)
    })
}

/// Computes the summary for an already-validated cassette.
fn summarise(cassette: &Cassette) -> EvalSummary {
    let mut providers: BTreeSet<String> = BTreeSet::new();
    let mut models: BTreeSet<String> = BTreeSet::new();
    let mut tool_calls: u64 = 0;
    let mut entries_with_usage: u64 = 0;
    let mut input_tokens: u64 = 0;
    let mut output_tokens: u64 = 0;
    let mut finish_reasons: BTreeMap<String, u64> = BTreeMap::new();

    for entry in cassette.entries.values() {
        providers.insert(entry.provider_id.clone());
        models.insert(entry.model_id.clone());
        tool_calls =
            tool_calls.saturating_add(u64::try_from(entry.tool_calls.len()).unwrap_or(u64::MAX));
        if let Some(usage) = entry.usage {
            entries_with_usage = entries_with_usage.saturating_add(1);
            input_tokens = input_tokens.saturating_add(usage.input_tokens);
            output_tokens = output_tokens.saturating_add(usage.output_tokens);
        }
        let count = finish_reasons
            .entry(finish_reason_label(entry.finish_reason).to_string())
            .or_insert(0);
        *count = count.saturating_add(1);
    }

    EvalSummary {
        schema_version: cassette.schema_version,
        entries: u64::try_from(cassette.entries.len()).unwrap_or(u64::MAX),
        providers: providers.into_iter().collect(),
        models: models.into_iter().collect(),
        tool_calls,
        entries_with_usage,
        input_tokens,
        output_tokens,
        finish_reasons,
    }
}

/// Stable label for a finish reason.
const fn finish_reason_label(reason: FinishReason) -> &'static str {
    match reason {
        FinishReason::Stop => "stop",
        FinishReason::Length => "length",
        FinishReason::ToolCalls => "tool_calls",
        FinishReason::ContentFiltered => "content_filtered",
        FinishReason::Other => "other",
        // FinishReason is non_exhaustive in spirit for consumers;
        // unknown future variants still need a label, not a panic.
        _ => "unknown",
    }
}

/// Renders the summary for humans.
pub(crate) fn render_human(path: &Path, summary: &EvalSummary) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "Cassette {} is valid.", path.display());
    let _ = writeln!(out, "  schema version: {}", summary.schema_version);
    let _ = writeln!(out, "  entries: {}", summary.entries);
    let _ = writeln!(out, "  providers: {}", list_names(&summary.providers));
    let _ = writeln!(out, "  models: {}", list_names(&summary.models));
    let _ = writeln!(out, "  tool calls: {}", summary.tool_calls);
    let _ = writeln!(
        out,
        "  tokens: {} input + {} output = {} total (from {} of {} entries with usage)",
        summary.input_tokens,
        summary.output_tokens,
        summary.total_tokens(),
        summary.entries_with_usage,
        summary.entries
    );
    if summary.finish_reasons.is_empty() {
        let _ = writeln!(out, "  finish reasons: none (empty cassette)");
    } else {
        let parts: Vec<String> = summary
            .finish_reasons
            .iter()
            .map(|(label, count)| format!("{label}={count}"))
            .collect();
        let _ = writeln!(out, "  finish reasons: {}", parts.join(", "));
    }
    out
}

/// Joins names for display, bounded to [`MAX_LISTED_NAMES`]; an
/// empty set renders as `(none)`.
fn list_names(names: &[String]) -> String {
    if names.is_empty() {
        return "(none)".to_string();
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::test_support::TempDir;

    /// Builds a cassette JSON fixture with two entries. Hashes are
    /// well-formed SHA-256 hex (64 lowercase hex chars), as
    /// validation requires.
    fn fixture_json() -> String {
        let hash_a = "a".repeat(64);
        let hash_b = "b".repeat(64);
        format!(
            r#"{{
  "schema_version": 1,
  "entries": {{
    "{hash_a}": {{
      "request_hash": "{hash_a}",
      "provider_id": "cloud-x",
      "model_id": "model-1",
      "content": "hello",
      "tool_calls": [
        {{"call_id": "c1", "name": "search", "arguments_json": "{{}}"}},
        {{"call_id": "c2", "name": "fetch", "arguments_json": "{{}}"}}
      ],
      "usage": {{"input_tokens": 100, "output_tokens": 25}},
      "finish_reason": "tool_calls"
    }},
    "{hash_b}": {{
      "request_hash": "{hash_b}",
      "provider_id": "local-y",
      "model_id": "model-2",
      "content": "world",
      "tool_calls": [],
      "finish_reason": "stop"
    }}
  }}
}}"#
        )
    }

    #[test]
    fn eval_summarises_valid_cassette() -> Result<()> {
        let temp = TempDir::new("eval")?;
        let path = temp.write("cassette.json", &fixture_json())?;
        let summary = eval_cassette(&path)?;
        assert_eq!(summary.schema_version, 1);
        assert_eq!(summary.entries, 2);
        assert_eq!(summary.providers, vec!["cloud-x", "local-y"]);
        assert_eq!(summary.models, vec!["model-1", "model-2"]);
        assert_eq!(summary.tool_calls, 2);
        assert_eq!(summary.entries_with_usage, 1);
        assert_eq!(summary.input_tokens, 100);
        assert_eq!(summary.output_tokens, 25);
        assert_eq!(summary.total_tokens(), 125);
        assert_eq!(summary.finish_reasons.get("stop"), Some(&1));
        assert_eq!(summary.finish_reasons.get("tool_calls"), Some(&1));
        Ok(())
    }

    #[test]
    fn eval_accepts_empty_cassette() -> Result<()> {
        let temp = TempDir::new("eval-empty")?;
        let path = temp.write("empty.json", r#"{"schema_version": 1, "entries": {}}"#)?;
        let summary = eval_cassette(&path)?;
        assert_eq!(summary.entries, 0);
        assert_eq!(summary.providers, Vec::<String>::new());
        assert_eq!(summary.total_tokens(), 0);
        Ok(())
    }

    #[test]
    fn eval_rejects_invalid_cassettes() -> Result<()> {
        let temp = TempDir::new("eval-invalid")?;

        let not_json = temp.write("bad.json", "this is not json")?;
        assert!(eval_cassette(&not_json).is_err());

        let bad_version = temp.write("v99.json", r#"{"schema_version": 99, "entries": {}}"#)?;
        assert!(eval_cassette(&bad_version).is_err());

        // Entry stored under a key that is not its request_hash.
        let hash_a = "a".repeat(64);
        let hash_b = "b".repeat(64);
        let tampered = temp.write(
            "tampered.json",
            &format!(
                r#"{{"schema_version": 1, "entries": {{"{hash_b}": {{
                    "request_hash": "{hash_a}",
                    "provider_id": "p", "model_id": "m",
                    "content": "x", "finish_reason": "stop"
                }}}}}}"#
            ),
        )?;
        assert!(eval_cassette(&tampered).is_err());

        assert!(eval_cassette(&temp.path().join("missing.json")).is_err());
        assert!(eval_cassette(temp.path()).is_err());
        Ok(())
    }

    #[test]
    fn eval_rejects_oversized_cassette_before_reading() -> Result<()> {
        let temp = TempDir::new("eval-oversize")?;
        let path = temp.path().join("huge.json");
        let file = std::fs::File::create(&path)
            .map_err(|e| RustyError::new(ErrorKind::Internal, e.to_string()))?;
        // Sparse file: length beyond the cap without writing 16 MiB.
        file.set_len(MAX_CASSETTE_BYTES + 1)
            .map_err(|e| RustyError::new(ErrorKind::Internal, e.to_string()))?;
        drop(file);
        let err = eval_cassette(&path);
        assert!(err.is_err());
        if let Err(err) = err {
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(err.message().contains("maximum"), "{}", err.message());
        }
        Ok(())
    }
}
