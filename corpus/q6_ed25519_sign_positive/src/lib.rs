pub fn certify(key_bytes: &[u8; 32], payload: &[u8]) {
    let key = ed25519_dalek::SigningKey::from_bytes(key_bytes);
    let signature = key.sign(payload);
}
