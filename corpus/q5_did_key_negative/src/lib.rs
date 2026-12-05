// The Ed25519 multicodec prefix is 0xed, 0x01 in documentation only.
pub const EXPLANATION: &str = "did:key prefixes such as 0xed, 0x01 are examples";

pub fn did(public_key_hash: &str) -> String {
    format!("did:web:example.com:keys:{}", public_key_hash)
}
