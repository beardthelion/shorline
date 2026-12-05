pub struct SignedReceipt {
    pub algorithm: String,
    pub payload: Vec<u8>,
    pub signatures: Vec<Vec<u8>>,
}
