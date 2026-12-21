pub(crate) struct Sig { pub created: i64, pub sig: Vec<u8>, pub components: Vec<String>, pub params: String }

impl Sig {
    pub(crate) fn check_created(&self) -> Result<(), String> {
        let now = Utc::now().timestamp();
        let age = now.saturating_sub(self.created);
        if age > MAX_AGE_SECS { return Err("stale".into()); }
        Ok(())
    }
}

pub(crate) fn verify_request(sig: &Sig, key: &ed25519_dalek::VerifyingKey) -> bool {
    if let Err(_e) = sig.check_created() { return false; }
    let input = crate::sign::build_input(&sig.components, &sig.params);
    key.verify(input.as_bytes(), &sig.sig).is_ok()
}
