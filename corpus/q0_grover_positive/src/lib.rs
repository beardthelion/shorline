use sha2::{Sha256, Sha384};
use hmac::Hmac;
use chacha20poly1305::XChaCha20Poly1305;

type HmacSha256 = Hmac<Sha256>;

pub fn hashes() {
    let _a = Sha256::new();
    let _b = Sha384::new();
}

pub fn cipher(key: &[u8]) {
    let _ = XChaCha20Poly1305::new_from_slice(key);
}

fn hkdf_sha256_impl() {}
