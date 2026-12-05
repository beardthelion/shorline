pub fn did(public_key_hash: &str) -> String {
    format!("did:web:example.com:keys:{}", public_key_hash)
}
