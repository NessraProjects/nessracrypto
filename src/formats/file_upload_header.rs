use crate::{errors::header_errors::HeaderError, symmetric::SupportedAlg};

pub const HEADER_SIZE: usize = 32;
pub const AAD_SIZE: usize = 32 + 8 + 1;
const MAGIC_BYTES: [u8; 4] = *b"NSRA";
const VERSION: u8 = 0x01;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NessraFileUploadHeader {
    magic: [u8; 4],
    version: u8,
    alg: u8,
    flags: [u8; 2],
    nominal_chunk_size: [u8; 4],
    file_id: [u8; 16],
    reserved: [u8; 4],
}

impl NessraFileUploadHeader {
    pub fn new(
        alg: SupportedAlg,
        file_id: [u8; 16],
        nominal_chunk_size: u32,
    ) -> Result<Self, HeaderError> {
        if nominal_chunk_size == 0 {
            return Err(HeaderError::ZeroChunkSize(nominal_chunk_size));
        }

        Ok(Self {
            magic: MAGIC_BYTES,
            version: VERSION,
            alg: alg.into(),
            flags: [0u8; 2],
            nominal_chunk_size: nominal_chunk_size.to_le_bytes(),
            file_id,
            reserved: [0u8; 4],
        })
    }

    pub fn encode(&self) -> [u8; self::HEADER_SIZE] {
        let mut out = [0u8; self::HEADER_SIZE];

        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.alg;
        out[6..8].copy_from_slice(&self.flags);
        out[8..12].copy_from_slice(&self.nominal_chunk_size);
        out[12..28].copy_from_slice(&self.file_id);
        out[28..32].copy_from_slice(&self.reserved);

        out
    }

    pub fn decode(header: &[u8]) -> Result<Self, HeaderError> {
        let arr: &[u8; HEADER_SIZE] = header
            .try_into()
            .map_err(|_| HeaderError::BadHeaderLength)?;

        let magic: [u8; 4] = arr[0..4].try_into().unwrap();
        if magic != MAGIC_BYTES {
            return Err(HeaderError::BadMagic);
        };

        let version: u8 = arr[4];
        if version != VERSION {
            return Err(HeaderError::UnsupportedVersion(version));
        };

        let alg = SupportedAlg::try_from(arr[5]).map_err(|_| HeaderError::UnknownAlg(arr[5]))?;

        let flags: [u8; 2] = arr[6..8].try_into().unwrap();
        if flags != [0u8; 2] {
            return Err(HeaderError::InvalidFlags);
        }

        let nominal_chunk_size: [u8; 4] = arr[8..12].try_into().unwrap();
        if u32::from_le_bytes(nominal_chunk_size) == 0 {
            return Err(HeaderError::ZeroChunkSize(u32::from_le_bytes(
                nominal_chunk_size,
            )));
        }

        let file_id: [u8; 16] = arr[12..28].try_into().unwrap();

        let reserved: [u8; 4] = arr[28..32].try_into().unwrap();
        if reserved != [0u8; 4] {
            return Err(HeaderError::InvalidReservedArray);
        };

        Ok(Self {
            magic,
            version,
            alg: alg.into(),
            flags,
            nominal_chunk_size,
            file_id,
            reserved,
        })
    }

    pub fn header_hash(&self) -> [u8; 32] {
        blake3::hash(&self.encode()).into()
    }

    pub fn nominal_chunk_size(&self) -> u32 {
        u32::from_le_bytes(self.nominal_chunk_size)
    }

    pub fn alg(&self) -> Result<SupportedAlg, HeaderError> {
        self.alg
            .try_into()
            .map_err(|_| HeaderError::UnknownAlg(self.alg))
    }

    pub fn file_id(&self) -> [u8; 16] {
        self.file_id
    }
}

impl NessraFileUploadHeader {
    pub fn chunk_aad(&self, chunk_index: u64, is_final: bool) -> [u8; AAD_SIZE] {
        let mut out = [0u8; 41];

        out[0..32].copy_from_slice(&self.header_hash());
        out[32..40].copy_from_slice(&chunk_index.to_le_bytes());
        out[40] = u8::from(is_final);

        out
    }
}
