pub(crate) struct Envelope<'a> { payload: &'a [u8], expires_at: u64 }

pub(crate) fn check_message(envelope: &Envelope<'_>, sig: &ed25519_dalek::Signature, verifying_key: &ed25519_dalek::VerifyingKey, now: u64) -> bool {
    let expired = now > envelope.expires_at;
    if expired {
        return false;
    }
    crate::identity::verify(envelope.payload, sig, verifying_key)
}
