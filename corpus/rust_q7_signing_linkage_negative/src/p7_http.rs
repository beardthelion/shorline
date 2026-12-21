pub(crate) struct Sig { pub created: i64, pub sig: Vec<u8> }

impl Sig {
    pub(crate) fn check_created(&self) -> Result<(), String> {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        let age = now.saturating_sub(self.created);
        if age > MAX_AGE_SECS { return Err("stale".into()); }
        Ok(())
    }
}

pub(crate) struct Req { pub id: u64 }

pub(crate) fn verify_request(sig: &Sig, req: &Req, key: &ed25519_dalek::VerifyingKey) -> bool {
    if let Err(_e) = sig.check_created() { return false; }
    let input = crate::p7_codec::canonical(req);
    key.verify(&input, &sig.sig).is_ok()
}
