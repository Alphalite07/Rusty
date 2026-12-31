//! Safe structured-output extraction promoting
//! [`getrusty_core::Untrusted`] model text into strongly typed
//! [`getrusty_core::Validated`] domain structs.

use getrusty_core::{Result, Untrusted, Validated};
use serde::de::DeserializeOwned;

/// Strips an optional Markdown JSON code fence and strictly
/// deserializes an untrusted model text payload into `T`, preserving
/// original taint provenance.
///
/// Accepted shapes are exactly:
/// - bare JSON, optionally surrounded by whitespace;
/// - a fenced block: an opening ` ``` ` line (with an optional
///   language tag such as `json`), the JSON, and a closing ` ``` `
///   line, with nothing but whitespace outside the fence.
///
/// Anything else — prose before or after the JSON, an unclosed fence,
/// trailing content after the closing fence, or JSON that does not
/// match `T` — is rejected. This strictness is the point: model
/// output that needs forgiving cleanup is model output that did not
/// follow the structured-output contract.
///
/// # Errors
/// Returns [`getrusty_core::ErrorKind::ValidationFailed`] if the payload
/// is not valid JSON matching `T` in one of the shapes above.
pub fn extract_validated_json<T>(untrusted: Untrusted<String>) -> Result<Validated<T>>
where
    T: DeserializeOwned,
{
    untrusted.validate_with(|raw| {
        let cleaned = strip_markdown_fence(raw.trim())
            .ok_or_else(|| "malformed markdown code fence".to_string())?;
        serde_json::from_str::<T>(cleaned).map_err(|err| err.to_string())
    })
}

/// Returns the JSON body of `input`, or `None` if `input` opens a
/// fence it does not cleanly close.
fn strip_markdown_fence(input: &str) -> Option<&str> {
    let Some(rest) = input.strip_prefix("```") else {
        return Some(input);
    };
    // Opening fence line: optional language tag, then a newline. A
    // fence with JSON on the same line (```json{...}) is rejected:
    // it is not a shape well-behaved structured output produces.
    let (tag, body) = rest.split_once('\n')?;
    let tag = tag.trim_end_matches('\r');
    if !tag
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+'))
    {
        return None;
    }
    let body = body.trim_end();
    let json = body.strip_suffix("```")?;
    // The closing fence must be on its own line (or the body is
    // empty), not glued to the JSON.
    if !json.is_empty() && !json.ends_with('\n') {
        return None;
    }
    Some(json.trim())
}

#[cfg(test)]
mod tests {
    use super::*;
    use getrusty_core::{ErrorKind, taint::untrusted_ai_output};
    use serde::Deserialize;

    #[derive(Debug, PartialEq, Eq, Deserialize)]
    struct Sentiment {
        label: String,
        score: u8,
    }

    fn extract(raw: &str) -> Result<Validated<Sentiment>> {
        extract_validated_json(untrusted_ai_output("test-model", raw.to_string()))
    }

    #[test]
    fn parses_bare_and_fenced_json() -> Result<()> {
        for raw in [
            "{\"label\": \"positive\", \"score\": 95}",
            "  {\"label\": \"positive\", \"score\": 95}\n",
            "```json\n{\"label\": \"positive\", \"score\": 95}\n```",
            "```\n{\"label\": \"positive\", \"score\": 95}\n```",
            "```json\r\n{\"label\": \"positive\", \"score\": 95}\r\n```",
        ] {
            let validated = extract(raw)?;
            assert_eq!(validated.get().label, "positive");
            assert_eq!(validated.get().score, 95);
        }
        Ok(())
    }

    #[test]
    fn rejects_prose_unclosed_fences_and_trailing_content() {
        for raw in [
            "Sure! Here is your JSON: {\"label\": \"positive\", \"score\": 95}",
            "{\"label\": \"positive\", \"score\": 95} Hope that helps!",
            "```json\n{\"label\": \"positive\", \"score\": 95}",
            "```json\n{\"label\": \"positive\", \"score\": 95}\n```\nDone!",
            "```json{\"label\": \"positive\", \"score\": 95}```",
            "{not valid json}",
            "{\"label\": \"positive\"}",
        ] {
            let res = extract(raw);
            assert!(res.is_err(), "should reject: {raw:?}");
            if let Err(err) = res {
                assert_eq!(err.kind(), ErrorKind::ValidationFailed);
            }
        }
    }
}
