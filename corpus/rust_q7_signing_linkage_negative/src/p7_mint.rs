pub(crate) fn mint(keypair: &ed25519_dalek::SigningKey) -> Vec<u8> { crate::p7_cert::issue_cert(keypair, "x") }
