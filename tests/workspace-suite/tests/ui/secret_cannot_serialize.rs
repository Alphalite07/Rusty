use getrusty_core::SecretString;

fn main() {
    let api_key = SecretString::new("sk-secret-value");
    // MUST FAIL TO COMPILE: SecretString must never serialize into
    // JSON or logs.
    let _ = serde_json::to_string(&api_key);
}
