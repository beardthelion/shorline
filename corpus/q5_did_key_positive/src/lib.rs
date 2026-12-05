pub fn did(public_key: &[u8]) -> String {
    let prefix = [0xed, 0x01];
    format!("did:key:z{:?}", public_key)
}
