use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
pub struct MessageEnvelope {
    pub payload: Vec<u8>,
    pub signature: Vec<u8>,
    pub alg: String,
}
