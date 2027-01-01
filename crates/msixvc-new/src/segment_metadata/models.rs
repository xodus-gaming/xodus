use msixvc_common::parse::byteorder::little_endian::*;
use msixvc_common::parse::{BinaryParse, BinaryTryParse, BytesReader, EmptyReader};

use bitflags::bitflags;
use thiserror::Error;
use uuid::Uuid;

// Flags

bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct SegmentFlags: u16 {
        const KEEP_ENCRYPTED_ON_DISK = 1;
    }
}

impl BinaryParse for SegmentFlags {
    type Output = Self;
    type Size = typenum::U2;

    fn parse<'a>(r: BytesReader<'a, Self::Size>) -> (Self::Output, EmptyReader<'a>) {
        let (flags, r) = r.read::<U16>();
        (SegmentFlags::from_bits_retain(flags), r)
    }
}

// Structs

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub version0: u32,
    pub version1: u32,
    pub header_length: u32,
    /// The number of segments.
    pub segment_count: u32,
    /// The length, in bytes, of the blob that contains the file paths.
    pub file_paths_length: u32,
    pub pduid: Uuid,
}

impl Header {
    const MAGIC: &[u8; 4] = b" PFX";
}

#[derive(Debug, Error)]
#[error(r#"invalid magic: expected {magic:?}, got {0:?}"#, magic = Header::MAGIC)]
pub struct InvalidMagic([u8; 4]);

impl BinaryTryParse for Header {
    type Output = Self;
    type Size = typenum::U100;
    type Error = InvalidMagic;

    fn try_parse<'a>(
        r: BytesReader<'a, Self::Size>,
    ) -> Result<(Self::Output, EmptyReader<'a>), Self::Error> {
        let r = r.magic(Self::MAGIC).map_err(InvalidMagic)?;

        let (version0, r) = r.read::<U32>();
        let (version1, r) = r.read::<U32>();
        let (header_length, r) = r.read::<U32>();
        let (segment_count, r) = r.read::<U32>();
        let (file_paths_length, r) = r.read::<U32>();

        let (pduid, r) = r.read::<Uuid>();

        let (_unknown, r) = r.array::<0x3c>();

        if header_length as usize != Self::SIZE {
            tracing::error!(
                header_length,
                expected = Self::SIZE,
                "XvdSegmentMetadataHeader length mismatch"
            );
        }

        Ok((
            Self {
                version0,
                version1,
                header_length,
                segment_count,
                file_paths_length,
                pduid,
            },
            r,
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    pub flags: SegmentFlags,
    /// Path length, in UTF-16 code units (2 bytes each).
    pub path_length: u16,
    /// Offset of the path string, relative to the start of the blob that
    /// contains the paths.
    pub path_offset: u32,
    pub filesize: u64,
}

impl BinaryParse for Segment {
    type Output = Self;
    type Size = typenum::U16;

    fn parse<'a>(r: BytesReader<'a, Self::Size>) -> (Self::Output, EmptyReader<'a>) {
        let (flags, r) = r.read::<SegmentFlags>();
        let (path_length, r) = r.read::<U16>();
        let (path_offset, r) = r.read::<U32>();
        let (filesize, r) = r.read::<U64>();

        (
            Self {
                flags,
                path_length,
                path_offset,
                filesize,
            },
            r,
        )
    }
}
