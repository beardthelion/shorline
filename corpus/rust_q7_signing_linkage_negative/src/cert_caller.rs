pub(crate) fn issue(keypair: &ed25519_dalek::SigningKey, subject: &str) -> Vec<u8> { crate::cert::sign_cert(keypair, subject) }
