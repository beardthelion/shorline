pub fn check_cert(key_bytes: &[u8; 32], payload: &[u8], signature: &[u8]) {
    let key = ed25519_dalek::VerifyingKey::from_bytes(key_bytes).unwrap();
    key.verify(payload, signature).unwrap();
}
