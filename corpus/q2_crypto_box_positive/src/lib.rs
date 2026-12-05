pub fn wrap(public_key: &PublicKey, secret_key: &SecretKey, nonce: &Nonce, plaintext: &[u8]) {
    let sealed_box = crypto_box::ChaChaBox::new(public_key, secret_key);
    let bytes = sealed_box.seal(nonce, plaintext).unwrap();
    let wrapped = sealed_box.encrypt(nonce, plaintext).unwrap();
}
