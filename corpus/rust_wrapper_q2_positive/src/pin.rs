pub fn store_pin(pin: &[u8], public_key: &crypto_box::PublicKey, secret_key: &crypto_box::SecretKey, nonce: &crypto_box::Nonce) {
    crate::encrypt::seal(pin, public_key, secret_key, nonce);
}
