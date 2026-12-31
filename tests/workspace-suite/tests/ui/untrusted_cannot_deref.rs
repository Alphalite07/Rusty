use getrusty_core::taint::untrusted_ai_output;

fn execute_sql(_query: &str) {}

fn main() {
    let raw = untrusted_ai_output("llm", "DROP TABLE users;".to_string());
    // MUST FAIL TO COMPILE: Untrusted<String> intentionally omits
    // Deref and AsRef, so it cannot be passed where &str is expected.
    execute_sql(&raw);
}
