pub fn certify(key: &MlDsaSigningKey, payload: &[u8]) {
    let signature = key.sign(payload);
}
