pub struct Session { pub expires_at: i64 }

impl Session {
    pub fn check_fresh(&self) -> Result<(), String> {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        if self.expires_at < now {
            return Err("stale".to_string());
        }
        Ok(())
    }
}
