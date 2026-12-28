use aes_gcm_siv::{
    Aes256GcmSiv, Nonce,
    aead::{Aead, Generate, Key, KeyInit, Payload},
};
use zeroize::Zeroize;

use crate::errors::crypto_errors::CipherError;

pub struct LibAes256GcmSiv {
    key: Key<Aes256GcmSiv>,
}

pub fn keygen() -> Key<Aes256GcmSiv> {
    Key::<Aes256GcmSiv>::generate()
}

pub fn new(key: Key<Aes256GcmSiv>) -> LibAes256GcmSiv {
    LibAes256GcmSiv { key }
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

impl crate::symmetric::Aead for LibAes256GcmSiv {
    fn encrypt(&self, nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, CipherError> {
        let nonce = to_nonce(nonce)?;
        let cipher = Aes256GcmSiv::new(&self.key);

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
        let cipher = Aes256GcmSiv::new(&self.key);

        let payload = Payload {
            msg: ciphertext,
            aad,
        };

        cipher
            .decrypt(&nonce, payload)
            .map_err(|_| CipherError::Decrypt)
    }
}

impl Drop for LibAes256GcmSiv {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}
