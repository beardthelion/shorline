pub(crate) fn build_input(components: &[&str], params: &str) -> String { String::new() }

pub(crate) fn sign_request(keypair: &ed25519_dalek::SigningKey) -> Vec<u8> {
    let created = Utc::now().timestamp();
    let nonce = generate_nonce();
    let params = format!("created={created};nonce={nonce}");
    let input = build_input(&["@method"], &params);
    keypair.sign(input.as_bytes()).to_bytes().to_vec()
}

#[cfg(test)]
mod tests {
    pub(crate) fn stale_verifier(sig: &crate::verify::Sig, key: &ed25519_dalek::VerifyingKey) -> bool {
        let input = crate::sign::build_input(&["@method"], "params");
        key.verify(input.as_bytes(), &sig.sig).is_ok()
    }
}
