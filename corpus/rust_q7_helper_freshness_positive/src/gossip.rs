pub(crate) fn check(input: &str, verifying_key: &ed25519_dalek::VerifyingKey) -> bool {
    let sig = match sig::Sig::parse(input) { Ok(s) => s, Err(_e) => return false };
    if let Err(_e) = sig.check_created() { return false; }
    let bytes = build_bytes(&sig.components);
    let sig_array = sig.signature_bytes.clone();
    crate::identity::verify(bytes.as_bytes(), &sig_array, verifying_key)
}
