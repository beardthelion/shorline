pub(crate) struct Sig { pub created: i64, pub sig: Vec<u8> }

pub(crate) fn verify_fresh(sig: &Sig, key: &ed25519_dalek::VerifyingKey) -> bool {
    let now = Utc::now().timestamp();
    if now.saturating_sub(sig.created) > MAX_AGE_SECS { return false; }
    let input = crate::shared::build_input(&["@method"], "params");
    key.verify(input.as_bytes(), &sig.sig).is_ok()
}

pub(crate) struct Old { pub bytes: Vec<u8>, pub sig: Vec<u8> }

pub(crate) fn verify_stale(old: &Old, key: &ed25519_dalek::VerifyingKey) -> bool {
    let input = crate::shared::build_input(&["@method"], "params");
    key.verify(input.as_bytes(), &old.sig).is_ok()
}
