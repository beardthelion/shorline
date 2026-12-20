pub(crate) fn check(msg: &Msg, session: &Session, sig: &[u8], verifying_key: &ed25519_dalek::VerifyingKey) -> Result<(), String> {
    session.check_fresh()?;
    crate::identity::verify(&msg.bytes, sig, verifying_key);
    Ok(())
}
