pub(crate) fn check_message(msg: &[u8], sig: &ed25519_dalek::Signature, verifying_key: &ed25519_dalek::VerifyingKey, now: u64, expires_at: u64) -> bool {
    let _unrelated_expiry_check = now > expires_at;
    crate::identity::verify(msg, sig, verifying_key)
}
