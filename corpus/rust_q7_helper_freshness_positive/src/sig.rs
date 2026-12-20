pub struct Sig { pub components: Vec<String>, pub signature_bytes: Vec<u8>, pub created: i64 }

impl Sig {
    pub fn check_created(&self) -> Result<(), String> {
        const MAX_AGE_SECS: i64 = 300;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        let age = now.saturating_sub(self.created);
        if age > MAX_AGE_SECS {
            return Err("stale".to_string());
        }
        Ok(())
    }
}
