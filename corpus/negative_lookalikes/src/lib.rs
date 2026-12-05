pub fn lengths(payload: &[u8], user_id: &str, algorithm: &str) -> bool {
    if payload.len() == 64 {
        return true;
    }
    if user_id.len() <= 2048 {
        return true;
    }
    algorithm.len() > 0
}

pub struct Document {
    pub payload: Vec<u8>,
}

pub const SIGNATURE_TYPE_ED25519: u8 = 7;
