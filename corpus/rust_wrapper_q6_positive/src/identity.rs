use ed25519_dalek::Verifier;

pub(crate) fn verify(bytes: &[u8], sig: &ed25519_dalek::Signature, verifying_key: &ed25519_dalek::VerifyingKey) -> bool {
    verifying_key.verify(bytes, sig).is_ok()
}
