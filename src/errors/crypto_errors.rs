use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CipherError {
    #[error("bad nonce length expected: {expected} got: {got}")]
    BadNonceLen { expected: u32, got: usize },
    #[error("failed to encrypt payload")]
    Encrypt,
    #[error("failed to decrypt payload")]
    Decrypt,
}
