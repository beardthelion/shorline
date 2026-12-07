use crypto_box::aead::Aead;
use crypto_box::{Nonce, PublicKey, SecretKey};

pub fn seal(payload: &[u8], public_key: &PublicKey, secret_key: &SecretKey, nonce: &Nonce) {
    let sealed_box = crypto_box::ChaChaBox::new(public_key, secret_key);
    let bytes = sealed_box.encrypt(nonce, payload).unwrap();
}
