pub(crate) fn send(keypair: &ed25519_dalek::SigningKey) -> Vec<u8> { crate::shared::sign_request(keypair) }
