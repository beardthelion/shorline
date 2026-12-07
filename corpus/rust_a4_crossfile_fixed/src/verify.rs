use ed25519_dalek::Verifier;

pub(crate) fn verify_message(msg: &crate::model::MessageEnvelope, verifier: &ed25519_dalek::VerifyingKey) -> bool {
    let Ok(signature) = ed25519_dalek::Signature::from_slice(&msg.signature) else {
        return false;
    };
    match msg.alg.as_str() {
        "ed25519" => verifier.verify(&msg.payload, &signature).is_ok(),
        _ => false,
    }
}
