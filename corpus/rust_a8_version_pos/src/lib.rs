pub mod format;
pub mod sign;

pub trait Signer {
    fn sign(&self, input: &[u8]);
}
