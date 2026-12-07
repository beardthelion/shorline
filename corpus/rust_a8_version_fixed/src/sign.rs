use crate::Signer;

pub fn sign_payload(payload: &[u8], signer: &dyn Signer) {
    let input = crate::format::signing_bytes(payload);
    signer.sign(&input);
}
