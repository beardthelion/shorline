pub fn signing_bytes(payload: &[u8]) -> Vec<u8> {
    let format_version = 1u8;
    let mut out = Vec::new();
    out.extend_from_slice(payload);
    out
}
