const FORMAT_VERSION: u8 = 1;

pub fn signing_bytes(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![FORMAT_VERSION];
    out.extend_from_slice(payload);
    out
}
