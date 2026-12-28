// src/tests/crypto.rs
//
// AI DISCLOSURE: THE BELOW CODE WAS WRITTEN ENTIRELY BY ARTIFICIAL INTELLIGENCE

use crate::errors::crypto_errors::CipherError;
use crate::symmetric::{Aead, Cipher, SupportedAlg, aes_gcm_siv, cc20p1305, xcc20p1305};

const MSG: &[u8] = b"Hello, World!";
const AAD: &[u8] = b"header-hash||0000000000000000||0";
const TAG_LEN: usize = 16;

const ALGS: [SupportedAlg; 3] = [
    SupportedAlg::AES256GCMSIV,
    SupportedAlg::CC20P1305,
    SupportedAlg::XCC20P1305,
];

const LENGTHS: [usize; 12] = [0, 1, 15, 16, 17, 31, 32, 33, 255, 256, 4096, 64 * 1024];

fn payload(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

fn key(seed: u8) -> [u8; 32] {
    [seed; 32]
}

fn cipher(alg: SupportedAlg) -> Cipher {
    Cipher::from_alg(alg, key(0x42))
}

// ------------------------------------------------------------ Cipher over all algs

#[test]
fn cipher_roundtrip_all_algs() {
    for alg in ALGS {
        let c = cipher(alg);
        let n = c.gen_nonce();

        let ct = c.encrypt(&n, MSG, AAD).expect("encrypt");
        let pt = c.decrypt(&n, &ct, AAD).expect("decrypt");

        assert_eq!(pt, MSG, "roundtrip failed for {alg:?}");
    }
}

#[test]
fn cipher_roundtrip_various_lengths_all_algs() {
    for alg in ALGS {
        let c = cipher(alg);

        for len in LENGTHS {
            let msg = payload(len);
            let n = c.gen_nonce();

            let ct = c.encrypt(&n, &msg, AAD).expect("encrypt");
            let pt = c.decrypt(&n, &ct, AAD).expect("decrypt");

            assert_eq!(pt, msg, "roundtrip failed for {alg:?}, length {len}");
        }
    }
}

#[test]
fn cipher_ciphertext_is_plaintext_plus_tag() {
    for alg in ALGS {
        let c = cipher(alg);

        for len in LENGTHS {
            let msg = payload(len);
            let n = c.gen_nonce();
            let ct = c.encrypt(&n, &msg, AAD).expect("encrypt");

            assert_eq!(
                ct.len(),
                len + TAG_LEN,
                "unexpected ciphertext length for {alg:?}, length {len}"
            );
        }
    }
}

#[test]
fn cipher_tampered_ciphertext_is_rejected_all_algs() {
    for alg in ALGS {
        let c = cipher(alg);
        let n = c.gen_nonce();
        let ct = c.encrypt(&n, MSG, AAD).expect("encrypt");

        for i in 0..ct.len() {
            let mut bad = ct.clone();
            bad[i] ^= 0x01;

            assert!(
                c.decrypt(&n, &bad, AAD).is_err(),
                "flipping byte {i} was accepted for {alg:?}"
            );
        }
    }
}

#[test]
fn cipher_tampered_aad_is_rejected_all_algs() {
    for alg in ALGS {
        let c = cipher(alg);
        let n = c.gen_nonce();
        let ct = c.encrypt(&n, MSG, AAD).expect("encrypt");

        for i in 0..AAD.len() {
            let mut bad = AAD.to_vec();
            bad[i] ^= 0x01;

            assert!(
                c.decrypt(&n, &ct, &bad).is_err(),
                "flipping AAD byte {i} was accepted for {alg:?}"
            );
        }
    }
}

#[test]
fn cipher_missing_aad_is_rejected_all_algs() {
    for alg in ALGS {
        let c = cipher(alg);
        let n = c.gen_nonce();
        let ct = c.encrypt(&n, MSG, AAD).expect("encrypt");

        assert!(c.decrypt(&n, &ct, &[]).is_err(), "{alg:?} accepted empty AAD");
    }
}

#[test]
fn cipher_truncated_ciphertext_is_rejected_all_algs() {
    for alg in ALGS {
        let c = cipher(alg);
        let n = c.gen_nonce();
        let ct = c.encrypt(&n, MSG, AAD).expect("encrypt");

        assert!(c.decrypt(&n, &ct[..ct.len() - 1], AAD).is_err());
        assert!(c.decrypt(&n, &[], AAD).is_err());
    }
}

#[test]
fn cipher_wrong_key_is_rejected_all_algs() {
    for alg in ALGS {
        let c = cipher(alg);
        let other = Cipher::from_alg(alg, key(0x43));
        let n = c.gen_nonce();

        let ct = c.encrypt(&n, MSG, AAD).expect("encrypt");

        assert!(other.decrypt(&n, &ct, AAD).is_err(), "{alg:?} accepted wrong key");
    }
}

#[test]
fn cipher_wrong_nonce_is_rejected_all_algs() {
    for alg in ALGS {
        let c = cipher(alg);
        let n = c.gen_nonce();
        let mut other = n.clone();
        other[0] ^= 0x01;

        let ct = c.encrypt(&n, MSG, AAD).expect("encrypt");

        assert!(c.decrypt(&other, &ct, AAD).is_err(), "{alg:?} accepted wrong nonce");
    }
}

#[test]
fn cipher_encryption_is_deterministic_for_a_fixed_nonce() {
    for alg in ALGS {
        let c = cipher(alg);
        let n = c.gen_nonce();

        let ct1 = c.encrypt(&n, MSG, AAD).expect("encrypt");
        let ct2 = c.encrypt(&n, MSG, AAD).expect("encrypt");

        assert_eq!(ct1, ct2, "{alg:?} was not deterministic");
    }
}

#[test]
fn cipher_different_nonce_gives_different_ciphertext() {
    for alg in ALGS {
        let c = cipher(alg);

        let ct1 = c.encrypt(&c.gen_nonce(), MSG, AAD).expect("encrypt");
        let ct2 = c.encrypt(&c.gen_nonce(), MSG, AAD).expect("encrypt");

        assert_ne!(ct1, ct2, "{alg:?} produced the same ciphertext for two nonces");
    }
}

#[test]
fn cipher_reports_its_alg() {
    for alg in ALGS {
        assert_eq!(cipher(alg).alg(), alg);
    }
}

#[test]
fn cipher_gen_nonce_has_the_declared_length() {
    for alg in ALGS {
        let c = cipher(alg);
        let n = c.gen_nonce();

        assert_eq!(n.len(), c.nonce_len(), "{alg:?}");
        assert_eq!(n.len(), alg.nonce_len(), "{alg:?}");
    }
}

#[test]
fn cipher_gen_nonce_is_random() {
    for alg in ALGS {
        let c = cipher(alg);

        assert_ne!(c.gen_nonce(), c.gen_nonce(), "{alg:?} repeated a nonce");
    }
}

#[test]
fn cipher_nonce_lengths_are_12_or_24() {
    assert_eq!(SupportedAlg::AES256GCMSIV.nonce_len(), 12);
    assert_eq!(SupportedAlg::CC20P1305.nonce_len(), 12);
    assert_eq!(SupportedAlg::XCC20P1305.nonce_len(), 24);
}

#[test]
fn cipher_rejects_wrong_nonce_length() {
    for alg in ALGS {
        let c = cipher(alg);

        let err = c.encrypt(&[0u8; 4], MSG, AAD).unwrap_err();
        assert_eq!(
            err,
            CipherError::BadNonceLen {
                expected: alg.nonce_len() as u32,
                got: 4
            },
            "{alg:?}"
        );

        let err = c.encrypt(&[0u8; 32], MSG, AAD).unwrap_err();
        assert_eq!(
            err,
            CipherError::BadNonceLen {
                expected: alg.nonce_len() as u32,
                got: 32
            },
            "{alg:?}"
        );
    }
}

// ------------------------------------------------------------ per-module ciphers

#[test]
fn aes_module_roundtrip() {
    let c = aes_gcm_siv::new(aes_gcm_siv::keygen());
    let n = aes_gcm_siv::gen_nonce();

    let ct = c.encrypt(&n, MSG, AAD).expect("encrypt");
    let pt = c.decrypt(&n, &ct, AAD).expect("decrypt");

    assert_eq!(pt, MSG);
}

#[test]
fn cc20p1305_module_roundtrip() {
    let c = cc20p1305::new(cc20p1305::keygen());
    let n = cc20p1305::gen_nonce();

    let ct = c.encrypt(&n, MSG, AAD).expect("encrypt");
    let pt = c.decrypt(&n, &ct, AAD).expect("decrypt");

    assert_eq!(pt, MSG);
}

#[test]
fn xcc20p1305_module_roundtrip() {
    let c = xcc20p1305::new(xcc20p1305::keygen());
    let n = xcc20p1305::gen_nonce();

    let ct = c.encrypt(&n, MSG, AAD).expect("encrypt");
    let pt = c.decrypt(&n, &ct, AAD).expect("decrypt");

    assert_eq!(pt, MSG);
}

#[test]
fn per_module_gen_nonce_lengths() {
    assert_eq!(aes_gcm_siv::gen_nonce().len(), 12);
    assert_eq!(cc20p1305::gen_nonce().len(), 12);
    assert_eq!(xcc20p1305::gen_nonce().len(), 24);
}

#[test]
fn per_module_keygen_lengths() {
    assert_eq!(aes_gcm_siv::keygen().len(), 32);
    assert_eq!(cc20p1305::keygen().len(), 32);
    assert_eq!(xcc20p1305::keygen().len(), 32);
}

// --------------------------------------------------------------- SupportedAlg

#[test]
fn supported_alg_roundtrips_through_its_byte() {
    for alg in ALGS {
        let byte: u8 = alg.into();

        assert_eq!(SupportedAlg::try_from(byte).unwrap(), alg);
    }
}

#[test]
fn supported_alg_bytes_are_distinct() {
    let a: u8 = SupportedAlg::AES256GCMSIV.into();
    let b: u8 = SupportedAlg::CC20P1305.into();
    let c: u8 = SupportedAlg::XCC20P1305.into();

    assert_ne!(a, b);
    assert_ne!(a, c);
    assert_ne!(b, c);
}

#[test]
fn supported_alg_bytes_match_the_format() {
    assert_eq!(u8::from(SupportedAlg::AES256GCMSIV), 0x01);
    assert_eq!(u8::from(SupportedAlg::CC20P1305), 0x02);
    assert_eq!(u8::from(SupportedAlg::XCC20P1305), 0x03);
}

#[test]
fn supported_alg_rejects_unknown_bytes() {
    assert!(SupportedAlg::try_from(0x00).is_err());
    assert!(SupportedAlg::try_from(0x04).is_err());
    assert!(SupportedAlg::try_from(0xff).is_err());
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
