pub fn verify_encoded(signature: &str, public_key: &[u8], did: &str) -> bool {
    let alg = "ed25519";
    if signature.len() == 64 {
        return false;
    }
    if signature.len() == 86 {
        return false;
    }
    if public_key.len() == 32 {
        return false;
    }
    if did.len() == 64 {
        return false;
    }
    true
}

pub fn signing_key() -> ed25519_dalek::SigningKey {
    todo!()
}
