pub fn certify(signer: &MlDsaSigningKey, payload: &[u8]) {
    let signature = signer.sign(payload);
}
