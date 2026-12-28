// src/tests/header.rs
//
// AI DISCLOSURE: THE BELOW CODE WAS WRITTEN ENTIRELY BY ARTIFICIAL INTELLIGENCE

use crate::errors::header_errors::HeaderError;
use crate::formats::file_upload_header::{HEADER_SIZE, NessraFileUploadHeader};
use crate::symmetric::SupportedAlg;

const FILE_ID: [u8; 16] = [
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
];

fn sample() -> NessraFileUploadHeader {
    NessraFileUploadHeader::new(SupportedAlg::AES256GCMSIV, FILE_ID, 8 << 20).unwrap()
}

#[test]
fn roundtrip() {
    let header = sample();
    let bytes = header.encode();
    let decoded = NessraFileUploadHeader::decode(&bytes).unwrap();

    assert_eq!(header, decoded);
}

#[test]
fn encode_is_32_bytes_with_expected_prefix() {
    let bytes = sample().encode();

    assert_eq!(bytes.len(), HEADER_SIZE);
    assert_eq!(&bytes[0..4], b"NSRA");
    assert_eq!(bytes[4], 0x01); // version
    assert_eq!(bytes[5], 0x01); // AES-256-GCM-SIV
    assert_eq!(&bytes[6..8], &[0u8, 0u8]); // flags
    assert_eq!(&bytes[8..12], &(8u32 << 20).to_le_bytes());
    assert_eq!(&bytes[12..28], &FILE_ID);
    assert_eq!(&bytes[28..32], &[0u8; 4]); // reserved
}

#[test]
fn accessors_return_what_was_put_in() {
    let header = sample();

    assert_eq!(header.nominal_chunk_size(), 8 << 20);
    assert_eq!(header.file_id(), FILE_ID);
    assert_eq!(header.alg().unwrap(), SupportedAlg::AES256GCMSIV);
}

#[test]
fn alg_roundtrips_through_the_byte() {
    for alg in [
        SupportedAlg::AES256GCMSIV,
        SupportedAlg::CC20P1305,
        SupportedAlg::XCC20P1305,
    ] {
        let header = NessraFileUploadHeader::new(alg, FILE_ID, 4096).unwrap();
        let decoded = NessraFileUploadHeader::decode(&header.encode()).unwrap();

        assert_eq!(decoded.alg().unwrap(), alg);
    }
}

#[test]
fn new_rejects_zero_chunk_size() {
    let err = NessraFileUploadHeader::new(SupportedAlg::AES256GCMSIV, FILE_ID, 0).unwrap_err();

    assert_eq!(err, HeaderError::ZeroChunkSize(0));
}

#[test]
fn decode_rejects_wrong_length() {
    let bytes = sample().encode();

    assert_eq!(
        NessraFileUploadHeader::decode(&bytes[..HEADER_SIZE - 1]).unwrap_err(),
        HeaderError::BadHeaderLength
    );
    assert_eq!(
        NessraFileUploadHeader::decode(&[]).unwrap_err(),
        HeaderError::BadHeaderLength
    );
    assert_eq!(
        NessraFileUploadHeader::decode(&[0u8; HEADER_SIZE + 1]).unwrap_err(),
        HeaderError::BadHeaderLength
    );
}

#[test]
fn decode_rejects_bad_magic() {
    let mut bytes = sample().encode();
    bytes[0] = b'X';

    assert_eq!(
        NessraFileUploadHeader::decode(&bytes).unwrap_err(),
        HeaderError::BadMagic
    );
}

#[test]
fn decode_rejects_unsupported_version() {
    let mut bytes = sample().encode();
    bytes[4] = 0x02;

    assert_eq!(
        NessraFileUploadHeader::decode(&bytes).unwrap_err(),
        HeaderError::UnsupportedVersion(0x02)
    );
}

#[test]
fn decode_rejects_unknown_alg() {
    let mut bytes = sample().encode();
    bytes[5] = 0xff;

    assert_eq!(
        NessraFileUploadHeader::decode(&bytes).unwrap_err(),
        HeaderError::UnknownAlg(0xff)
    );
}

#[test]
fn decode_rejects_non_zero_flags() {
    let mut bytes = sample().encode();
    bytes[6] = 0x01;

    assert_eq!(
        NessraFileUploadHeader::decode(&bytes).unwrap_err(),
        HeaderError::InvalidFlags
    );
}

#[test]
fn decode_rejects_zero_chunk_size() {
    let mut bytes = sample().encode();
    bytes[8..12].copy_from_slice(&0u32.to_le_bytes());

    assert_eq!(
        NessraFileUploadHeader::decode(&bytes).unwrap_err(),
        HeaderError::ZeroChunkSize(0)
    );
}

#[test]
fn decode_rejects_non_zero_reserved() {
    let mut bytes = sample().encode();
    bytes[28] = 0x01;

    assert_eq!(
        NessraFileUploadHeader::decode(&bytes).unwrap_err(),
        HeaderError::InvalidReservedArray
    );
}

#[test]
fn header_hash_is_stable_and_sensitive() {
    let header = sample();
    let hash = header.header_hash();

    assert_eq!(hash, header.header_hash());
    assert_eq!(hash.len(), 32);

    // Any byte of the encoded header changing must change the hash.
    let mut bytes = header.encode();
    bytes[12] ^= 0x01; // file_id
    let other = NessraFileUploadHeader::decode(&bytes).unwrap();
    assert_ne!(hash, other.header_hash());
}
