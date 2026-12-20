pub(crate) fn build_only(components: &[&str], params: &str) -> String { String::new() }

pub(crate) fn sign_unsigned(keypair: &ed25519_dalek::SigningKey) -> Vec<u8> {
    let created = Utc::now().timestamp();
    let nonce = generate_nonce();
    let params = format!("created={created};nonce={nonce}");
    let input = build_only(&["@method"], &params);
    keypair.sign(input.as_bytes()).to_bytes().to_vec()
}
