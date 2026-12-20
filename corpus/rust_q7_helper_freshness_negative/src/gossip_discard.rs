pub(crate) fn check(msg: &Msg, sig: &[u8], verifying_key: &ed25519_dalek::VerifyingKey) -> Result<(), String> {
    let _ = msg.check_fresh();
    crate::identity::verify(&msg.bytes, sig, verifying_key);
    Ok(())
}
