pub fn digest(payload: &[u8]) {
    let mut digest = sha2::Sha512::new();
    digest.update(payload);
}

pub fn seal(key: &[u8]) {
    let cipher = chacha20poly1305::XChaCha20Poly1305::new(key.into());
    let _ = cipher;
}

type HmacSha512 = hmac::Hmac<sha2::Sha512>;

pub fn hkdf_sha512(input: &[u8]) -> &[u8] {
    input
}
