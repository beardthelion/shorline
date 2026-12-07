use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::XNonce;

pub fn seal(payload: &[u8], key: &[u8], nonce: &XNonce) {
    let cipher = chacha20poly1305::XChaCha20Poly1305::new_from_slice(key).unwrap();
    let bytes = cipher.encrypt(nonce, payload).unwrap();
}
