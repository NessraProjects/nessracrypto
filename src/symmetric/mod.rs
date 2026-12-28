use thiserror::Error;

use crate::{
    errors::crypto_errors::CipherError,
    symmetric::{aes_gcm_siv::LibAes256GcmSiv, cc20p1305::Cc20P1305, xcc20p1305::XCc20P1305},
};

pub mod aes_gcm_siv;
pub mod cc20p1305;
pub mod xcc20p1305;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupportedAlg {
    AES256GCMSIV,
    CC20P1305,
    XCC20P1305,
}

#[derive(Debug, Error)]
pub enum AlgError {
    #[error("unknown or unsupported algorithm")]
    UnknownAlg(u8),
}

impl From<SupportedAlg> for u8 {
    fn from(value: SupportedAlg) -> Self {
        match value {
            SupportedAlg::AES256GCMSIV => 0x01,
            SupportedAlg::CC20P1305 => 0x02,
            SupportedAlg::XCC20P1305 => 0x03,
        }
    }
}

impl TryFrom<u8> for SupportedAlg {
    type Error = AlgError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(SupportedAlg::AES256GCMSIV),
            0x02 => Ok(SupportedAlg::CC20P1305),
            0x03 => Ok(SupportedAlg::XCC20P1305),
            _ => Err(AlgError::UnknownAlg(value)),
        }
    }
}

// aead

pub trait Aead {
    fn encrypt(&self, nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, CipherError>;
    fn decrypt(&self, nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, CipherError>;
}

// cipher

impl SupportedAlg {
    pub fn nonce_len(&self) -> usize {
        match &self {
            SupportedAlg::CC20P1305 | SupportedAlg::AES256GCMSIV => 12,
            SupportedAlg::XCC20P1305 => 24,
        }
    }
}

pub enum Cipher {
    Aes256GcmSiv(LibAes256GcmSiv),
    Cc20P1305(Cc20P1305),
    XCc20P1305(XCc20P1305),
}

impl Cipher {
    pub fn gen_nonce(&self) -> Vec<u8> {
        match self {
            Cipher::Aes256GcmSiv(_) => aes_gcm_siv::gen_nonce().to_vec(),
            Cipher::Cc20P1305(_) => cc20p1305::gen_nonce().to_vec(),
            Cipher::XCc20P1305(_) => xcc20p1305::gen_nonce().to_vec(),
        }
    }

    pub fn from_alg(alg: SupportedAlg, key: [u8; 32]) -> Self {
        match alg {
            SupportedAlg::AES256GCMSIV => Cipher::Aes256GcmSiv(aes_gcm_siv::new(key.into())),
            SupportedAlg::CC20P1305 => Cipher::Cc20P1305(cc20p1305::new(key.into())),
            SupportedAlg::XCC20P1305 => Cipher::XCc20P1305(xcc20p1305::new(key.into())),
        }
    }

    pub fn alg(&self) -> SupportedAlg {
        match self {
            Cipher::Aes256GcmSiv(_) => SupportedAlg::AES256GCMSIV,
            Cipher::Cc20P1305(_) => SupportedAlg::CC20P1305,
            Cipher::XCc20P1305(_) => SupportedAlg::XCC20P1305,
        }
    }

    pub fn nonce_len(&self) -> usize {
        self.alg().nonce_len()
    }
}

impl Aead for Cipher {
    fn encrypt(&self, nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, CipherError> {
        match self {
            Cipher::Aes256GcmSiv(c) => c.encrypt(nonce, plaintext, aad),
            Cipher::Cc20P1305(c) => c.encrypt(nonce, plaintext, aad),
            Cipher::XCc20P1305(c) => c.encrypt(nonce, plaintext, aad),
        }
    }

    fn decrypt(&self, nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, CipherError> {
        match self {
            Cipher::Aes256GcmSiv(c) => c.decrypt(nonce, ciphertext, aad),
            Cipher::Cc20P1305(c) => c.decrypt(nonce, ciphertext, aad),
            Cipher::XCc20P1305(c) => c.decrypt(nonce, ciphertext, aad),
        }
    }
}
