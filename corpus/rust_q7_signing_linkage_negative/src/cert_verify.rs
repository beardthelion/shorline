pub(crate) struct Cert { pub created: i64, pub sig: Vec<u8> }

pub(crate) fn verify_cert(cert: &Cert, key: &ed25519_dalek::VerifyingKey, subject: &str) -> bool {
    let bytes = crate::cert::build_cert_bytes(subject, cert.created);
    key.verify(&bytes, &cert.sig).is_ok()
}
