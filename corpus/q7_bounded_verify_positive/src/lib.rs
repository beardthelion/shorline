pub fn check_request(key_bytes: &[u8; 32], payload: &[u8], signature: &[u8], now: u64, expires_at: u64) {
    let key = ed25519_dalek::VerifyingKey::from_bytes(key_bytes).unwrap();
    if now > expires_at {
        return;
    }
    key.verify(payload, signature).unwrap();
}
