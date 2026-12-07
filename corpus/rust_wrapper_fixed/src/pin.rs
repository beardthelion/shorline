use chacha20poly1305::XNonce;

pub fn store_pin(pin: &[u8], key: &[u8], nonce: &XNonce) {
    crate::aead::seal(pin, key, nonce);
}
