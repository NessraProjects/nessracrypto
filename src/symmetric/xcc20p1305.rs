use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, Generate, Key, KeyInit},
};

pub struct XCc20P1305 {
    key: Key<XChaCha20Poly1305>,
}

pub trait XCC20P1305Methods {
    fn encrypt(&self, nonce: XNonce, plaintext: &[u8]) -> Result<Vec<u8>, chacha20poly1305::Error>;

    fn decrypt(
        &self,
        nonce: XNonce,
        ciphertext: Vec<u8>,
    ) -> Result<Vec<u8>, chacha20poly1305::Error>;

    fn gen_nonce() -> XNonce;
}

impl XCC20P1305Methods for XCc20P1305 {
    fn encrypt(&self, nonce: XNonce, plaintext: &[u8]) -> Result<Vec<u8>, chacha20poly1305::Error> {
        let cipher = XChaCha20Poly1305::new(&self.key);

        cipher.encrypt(&nonce, plaintext)
    }

    fn decrypt(
        &self,
        nonce: XNonce,
        ciphertext: Vec<u8>,
    ) -> Result<Vec<u8>, chacha20poly1305::Error> {
        let cipher = XChaCha20Poly1305::new(&self.key);

        cipher.decrypt(&nonce, ciphertext.as_ref())
    }

    fn gen_nonce() -> XNonce {
        XNonce::generate()
    }
}

pub fn new(key: Key<XChaCha20Poly1305>) -> XCc20P1305 {
    XCc20P1305 { key }
}

pub fn keygen() -> Key<XChaCha20Poly1305> {
    Key::<XChaCha20Poly1305>::generate()
}
