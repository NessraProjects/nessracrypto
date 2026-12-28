use aes_gcm_siv::{
    Aes256GcmSiv, Nonce,
    aead::{Aead, Generate, Key, KeyInit},
};
use zeroize::Zeroize;

pub trait AESGCMSIVMethods {
    fn encrypt(&self, nonce: Nonce, plaintext: &[u8]) -> Result<Vec<u8>, aes_gcm_siv::Error>;

    fn decrypt(&self, nonce: Nonce, ciphertext: &[u8]) -> Result<Vec<u8>, aes_gcm_siv::Error>;

    fn gen_nonce() -> Nonce;
}

pub struct LibAes256GcmSiv {
    key: Key<Aes256GcmSiv>,
}

pub fn keygen() -> Key<Aes256GcmSiv> {
    Key::<Aes256GcmSiv>::generate()
}

pub fn new(key: Key<Aes256GcmSiv>) -> LibAes256GcmSiv {
    LibAes256GcmSiv { key }
}

impl AESGCMSIVMethods for LibAes256GcmSiv {
    fn encrypt(&self, nonce: Nonce, plaintext: &[u8]) -> Result<Vec<u8>, aes_gcm_siv::Error> {
        let cipher = Aes256GcmSiv::new(&self.key);

        cipher.encrypt(&nonce, plaintext)
    }

    fn decrypt(&self, nonce: Nonce, ciphertext: &[u8]) -> Result<Vec<u8>, aes_gcm_siv::Error> {
        let cipher = Aes256GcmSiv::new(&self.key);
        let plaintext = cipher.decrypt(&nonce, ciphertext);

        return plaintext.to_owned();
    }

    fn gen_nonce() -> Nonce {
        Nonce::generate()
    }
}

impl Drop for LibAes256GcmSiv {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}
