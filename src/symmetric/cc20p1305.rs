use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead, Generate, Key, KeyInit, Payload},
};
use zeroize::Zeroize;

use crate::errors::crypto_errors::CipherError;

pub struct Cc20P1305 {
    key: Key<ChaCha20Poly1305>,
}

pub fn keygen() -> Key<ChaCha20Poly1305> {
    Key::<ChaCha20Poly1305>::generate()
}

pub fn new(key: Key<ChaCha20Poly1305>) -> Cc20P1305 {
    Cc20P1305 { key }
}

pub fn gen_nonce() -> [u8; 12] {
    Nonce::generate().into()
}

fn to_nonce(bytes: &[u8]) -> Result<Nonce, CipherError> {
    let arr: [u8; 12] = bytes.try_into().map_err(|_| CipherError::BadNonceLen {
        expected: 12,
        got: bytes.len(),
    })?;

    Ok(Nonce::from(arr))
}

impl crate::symmetric::Aead for Cc20P1305 {
    fn encrypt(&self, nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, CipherError> {
        let nonce = to_nonce(nonce)?;
        let cipher = ChaCha20Poly1305::new(&self.key);

        let payload = Payload {
            msg: plaintext,
            aad,
        };

        cipher
            .encrypt(&nonce, payload)
            .map_err(|_| CipherError::Encrypt)
    }

    fn decrypt(&self, nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, CipherError> {
        let nonce = to_nonce(nonce)?;
        let cipher = ChaCha20Poly1305::new(&self.key);

        let payload = Payload {
            msg: ciphertext,
            aad,
        };

        cipher
            .decrypt(&nonce, payload)
            .map_err(|_| CipherError::Decrypt)
    }
}

impl Drop for Cc20P1305 {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}
