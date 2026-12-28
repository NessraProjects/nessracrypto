use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum HeaderError {
    #[error("invalid or malformed magic value")]
    BadMagic,
    #[error("invalid or unsupported version: {0}")]
    UnsupportedVersion(u8),
    #[error("header size does not match expected length")]
    BadHeaderLength,
    #[error("unknown or unsupported encryption algorithm: {0}")]
    UnknownAlg(u8),
    #[error("invalid or malformed reserved array")]
    InvalidReservedArray,
    #[error("invalid or malformed flags")]
    InvalidFlags,
    #[error("chunk size is zero: {0}")]
    ZeroChunkSize(u32),
}
