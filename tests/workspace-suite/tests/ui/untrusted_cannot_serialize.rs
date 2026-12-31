use getrusty_core::taint::untrusted_ai_output;

fn main() {
    let raw = untrusted_ai_output("llm", "unvalidated text".to_string());
    // MUST FAIL TO COMPILE: Untrusted<T> intentionally omits
    // serde::Serialize, so unvalidated payloads cannot leak into
    // serialized output.
    let _ = serde_json::to_string(&raw);
}
