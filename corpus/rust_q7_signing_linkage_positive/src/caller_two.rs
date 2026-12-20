pub(crate) fn relay(keypair: &ed25519_dalek::SigningKey) -> Vec<u8> { crate::sign::sign_request(keypair) }
