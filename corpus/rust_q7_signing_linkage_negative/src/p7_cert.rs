pub(crate) struct Cert { pub subject: String, pub issued: i64 }

pub(crate) fn issue_cert(keypair: &ed25519_dalek::SigningKey, subject: &str) -> Vec<u8> {
    let issued = Utc::now().timestamp();
    let body = Cert { subject: subject.to_string(), issued };
    let bytes = crate::p7_codec::canonical(&body);
    keypair.sign(&bytes).to_bytes().to_vec()
}
