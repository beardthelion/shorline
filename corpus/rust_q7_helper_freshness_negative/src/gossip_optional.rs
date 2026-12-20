pub(crate) fn check(token: &Token, sig: &[u8], verifying_key: &ed25519_dalek::VerifyingKey) -> Result<(), String> {
    token.check_expiry()?;
    crate::identity::verify(&token.bytes, sig, verifying_key);
    Ok(())
}
