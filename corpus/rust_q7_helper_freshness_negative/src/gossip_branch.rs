pub(crate) fn check(msg: &Msg, sig: &[u8], verifying_key: &ed25519_dalek::VerifyingKey, strict: bool) -> Result<(), String> {
    if strict {
        msg.check_fresh()?;
    }
    crate::identity::verify(&msg.bytes, sig, verifying_key);
    Ok(())
}
