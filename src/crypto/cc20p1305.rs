use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead, AeadCore, Generate, Key, KeyInit},
};

pub struct Cc20P1305 {
    key: Key<ChaCha20Poly1305>,
}

pub trait CC20P1305Methods {
    fn encrypt(&self, nonce: Nonce, plaintext: &[u8]) -> Result<Vec<u8>, chacha20poly1305::Error>;

    fn decrypt(
        &self,
        nonce: Nonce,
        ciphertext: Vec<u8>,
    ) -> Result<Vec<u8>, chacha20poly1305::Error>;

    fn gen_nonce() -> Nonce;
}

impl CC20P1305Methods for Cc20P1305 {
    fn encrypt(&self, nonce: Nonce, plaintext: &[u8]) -> Result<Vec<u8>, chacha20poly1305::Error> {
        let cipher = ChaCha20Poly1305::new(&self.key);

        cipher.encrypt(&nonce, plaintext)
    }

    fn decrypt(
        &self,
        nonce: Nonce,
        ciphertext: Vec<u8>,
    ) -> Result<Vec<u8>, chacha20poly1305::Error> {
        let cipher = ChaCha20Poly1305::new(&self.key);

        cipher.decrypt(&nonce, ciphertext.as_ref())
    }

    fn gen_nonce() -> Nonce {
        Nonce::generate()
    }
}

pub fn new(key: Key<ChaCha20Poly1305>) -> Cc20P1305 {
    Cc20P1305 { key }
}

pub fn keygen() -> Key<ChaCha20Poly1305> {
    Key::<ChaCha20Poly1305>::generate()
}
