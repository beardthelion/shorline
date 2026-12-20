pub struct Token { pub bytes: Vec<u8>, pub exp: Option<i64> }

impl Token {
    pub fn check_expiry(&self) -> Result<(), String> {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        if let Some(exp) = self.exp {
            if exp < now {
                return Err("stale".to_string());
            }
        }
        Ok(())
    }
}
