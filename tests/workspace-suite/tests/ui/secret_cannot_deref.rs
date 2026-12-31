use getrusty_core::SecretString;

fn send_header(_value: &str) {}

fn main() {
    let api_key = SecretString::new("sk-secret-value");
    // MUST FAIL TO COMPILE: SecretString intentionally omits Deref
    // and AsRef<str>; the only way out is the explicit, auditable
    // expose_secret() call.
    send_header(&api_key);
}
