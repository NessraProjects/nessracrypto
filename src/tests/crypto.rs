use zeroize::Zeroize;

use crate::symmetric::{
    aes_gcm_siv::{self, AESGCMSIVMethods, LibAes256GcmSiv},
    cc20p1305::{self, CC20P1305Methods, Cc20P1305},
    xcc20p1305::{self, XCC20P1305Methods, XCc20P1305},
};

#[test]
pub fn aes_fullchain() {
    let mut key = aes_gcm_siv::keygen();
    let cipher = aes_gcm_siv::new(key.clone());
    key.zeroize();

    let nonce = LibAes256GcmSiv::gen_nonce();

    let msg = b"Hello, World!";

    let ciphertext_res = cipher.encrypt(nonce.clone(), msg);
    let ciphertext = match ciphertext_res {
        Ok(ciphertext) => ciphertext,
        Err(err) => panic!("Error occured while encrypting with AES: {err:?}"),
    };

    let plaintext_res = cipher.decrypt(nonce, &ciphertext);
    let plaintext = match plaintext_res {
        Ok(plaintext) => plaintext,
        Err(err) => panic!("Error occured while decrypting with AES: {err:?}"),
    };

    assert_eq!(msg.to_vec(), plaintext);
}

#[test]
pub fn aes_nonce_gen() {
    let nonce = LibAes256GcmSiv::gen_nonce();

    assert_eq!(nonce.len(), 12);
}

#[test]
pub fn aes_keygen() {
    let key = aes_gcm_siv::keygen();

    assert_eq!(key.len(), 32)
}

// cc20p1305 tests

#[test]
pub fn cc20p1305_fullchain() {
    let mut key = cc20p1305::keygen();
    let cipher = cc20p1305::new(key);
    key.zeroize();

    let nonce = Cc20P1305::gen_nonce();

    let msg = b"Hello, World!";

    let ciphertext_res = cipher.encrypt(nonce, msg);
    let ciphertext = match ciphertext_res {
        Ok(c) => c,
        Err(e) => panic!("Error occured while encrypting with CC20P1305: {e:?}"),
    };

    let plaintext_res = cipher.decrypt(nonce, ciphertext);
    let plaintext = match plaintext_res {
        Ok(p) => p.to_owned(),
        Err(e) => panic!("Error occured while decrypting with CC20P1305: {e:?}"),
    };

    assert_eq!(msg.to_vec(), plaintext);
}

#[test]
pub fn cc20p1305_nonce_gen() {
    let nonce = Cc20P1305::gen_nonce();

    assert_eq!(nonce.len(), 12)
}

#[test]
pub fn cc20p1305_keygen() {
    let key = cc20p1305::keygen();

    assert_eq!(key.len(), 32)
}

#[test]
pub fn xcc20p1035_keygen() {
    let key = xcc20p1305::keygen();

    assert_eq!(key.len(), 32)
}

#[test]
pub fn xcc20p1305_nonce_gen() {
    let nonce = XCc20P1305::gen_nonce();

    assert_eq!(nonce.len(), 24)
}

#[test]
pub fn xcc20p1305_fullchain() {
    let mut key = xcc20p1305::keygen();
    let cipher = xcc20p1305::new(key);
    key.zeroize();

    let nonce = XCc20P1305::gen_nonce();

    let msg = b"Hello, World!";

    let ciphertext_res = cipher.encrypt(nonce, msg);
    let ciphertext = match ciphertext_res {
        Ok(c) => c,
        Err(e) => panic!("Error occured while encrypting with XCC20P1305: {e:?}"),
    };

    let plaintext_res = cipher.decrypt(nonce, ciphertext);
    let plaintext = match plaintext_res {
        Ok(p) => p.to_owned(),
        Err(e) => panic!("Error occured while decrypting with XCC20P1305: {e:?}"),
    };

    assert_eq!(msg.to_vec(), plaintext);
}
