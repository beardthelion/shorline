pub fn install() {
    let _installed = rustls::crypto::ring::default_provider().install_default();
}
