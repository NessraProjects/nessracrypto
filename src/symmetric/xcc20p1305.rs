use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, Generate, Key, KeyInit, Payload},
};
use zeroize::Zeroize;

use crate::errors::crypto_errors::CipherError;

pub struct XCc20P1305 {
    key: Key<XChaCha20Poly1305>,
}

pub fn keygen() -> Key<XChaCha20Poly1305> {
    Key::<XChaCha20Poly1305>::generate()
}

pub fn new(key: Key<XChaCha20Poly1305>) -> XCc20P1305 {
    XCc20P1305 { key }
}

pub fn gen_nonce() -> [u8; 24] {
    XNonce::generate().into()
}

fn to_nonce(bytes: &[u8]) -> Result<XNonce, CipherError> {
    let arr: [u8; 24] = bytes.try_into().map_err(|_| CipherError::BadNonceLen {
        expected: 24,
        got: bytes.len(),
    })?;

    Ok(XNonce::from(arr))
}

impl crate::symmetric::Aead for XCc20P1305 {
    fn encrypt(&self, nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, CipherError> {
        let nonce = to_nonce(nonce)?;
        let cipher = XChaCha20Poly1305::new(&self.key);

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
        let cipher = XChaCha20Poly1305::new(&self.key);

        let payload = Payload {
            msg: ciphertext,
            aad,
        };

        cipher
            .decrypt(&nonce, payload)
            .map_err(|_| CipherError::Decrypt)
    }
}

impl Drop for XCc20P1305 {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}
