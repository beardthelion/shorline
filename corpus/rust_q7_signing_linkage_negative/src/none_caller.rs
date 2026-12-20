pub(crate) fn send_unsigned(keypair: &ed25519_dalek::SigningKey) -> Vec<u8> { crate::none_sign::sign_unsigned(keypair) }
