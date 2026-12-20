pub(crate) fn build_cert_bytes(subject: &str, now: i64) -> Vec<u8> { vec![] }

pub(crate) fn sign_cert(keypair: &ed25519_dalek::SigningKey, subject: &str) -> Vec<u8> {
    let now = Utc::now().timestamp();
    let bytes = build_cert_bytes(subject, now);
    keypair.sign(&bytes).to_bytes().to_vec()
}
