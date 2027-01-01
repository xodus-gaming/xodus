use crate::layout::*;

use msixvc_common::parse::byteorder::little_endian::*;
use msixvc_common::parse::structs::{Filetime, Utf16LeLossy};
use msixvc_common::parse::{BinaryParse, BinaryTryParse, BytesReader, EmptyReader};

use bitflags::bitflags;
use jiff::Timestamp;
use num_enum::{FromPrimitive, IntoPrimitive};
use thiserror::Error;
use typenum::Diff;
use uuid::{NonNilUuid, Uuid};

use std::collections::HashMap;

// Flags

bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct XvcInfoFlags: u32 {}
}

impl BinaryParse for XvcInfoFlags {
    type Output = Self;
    type Size = typenum::U4;

    fn parse<'a>(r: BytesReader<'a, Self::Size>) -> (Self::Output, EmptyReader<'a>) {
        let (flags, r) = r.read::<U32>();
        (XvcInfoFlags::from_bits_retain(flags), r)
    }
}

bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct RegionFlags: u32 {
        const RESIDENT = 1 << 0;
        const INITIAL_PLAY = 1 << 1;
        const PREVIEW = 1 << 2;
        const FILE_SYSTEM_METADATA = 1 << 3;
        const PRESENT = 1 << 4;
        const ON_DEMAND = 1 << 5;
        const AVAILABLE = 1 << 6;
    }
}

impl BinaryParse for RegionFlags {
    type Output = Self;
    type Size = typenum::U4;

    fn parse<'a>(r: BytesReader<'a, Self::Size>) -> (Self::Output, EmptyReader<'a>) {
        let (flags, r) = r.read::<U32>();
        (RegionFlags::from_bits_retain(flags), r)
    }
}

// Enums

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, FromPrimitive, IntoPrimitive)]
#[repr(u32)]
pub enum RegionId {
    MetadataXvc = 0x40000001,
    MetadataFilesystem = 0x40000002,
    Unknown = 0x40000003,
    EmbeddedXvd = 0x40000004,
    Header = 0x40000005,
    MutableData = 0x40000006,
    #[num_enum(catch_all)]
    Other(u32),
}

impl BinaryParse for RegionId {
    type Output = Self;
    type Size = typenum::U4;

    fn parse<'a>(r: BytesReader<'a, Self::Size>) -> (Self::Output, EmptyReader<'a>) {
        let (val, r) = r.read::<U32>();
        (Self::from(val), r)
    }
}

// Structs

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub content_id: Uuid,
    pub xvc_encryption_key_id: HashMap<usize, NonNilUuid>,
    pub description: String,
    pub version: u32,
    pub region_count: u32,
    pub flags: XvcInfoFlags,
    pub key_count: u16,
    pub initial_play_region_id: RegionId,
    pub initial_play_offset: Pages,
    pub file_time_created: Timestamp,
    pub preview_region_id: RegionId,
    pub update_segment_count: u32,
    pub preview_offset: Pages,
    pub region_specifier_count: u32,
}

#[derive(Debug, Error)]
pub enum HeaderParseError {
    #[error("invalid initial_play offset {0:?}: must be a multiple of page size ({PAGE_SIZE})")]
    InvalidInitialPlayOffset(Bytes),

    #[error("invalid preview offset {0:?}: must be a multiple of page size ({PAGE_SIZE})")]
    InvalidPreviewOffset(Bytes),
}

impl BinaryTryParse for Header {
    type Output = Self;
    type Size = Diff<typenum::U4096, typenum::U600>;
    type Error = HeaderParseError;

    fn try_parse<'a>(
        r: BytesReader<'a, Self::Size>,
    ) -> Result<(Self::Output, EmptyReader<'a>), Self::Error> {
        let (content_id, r) = r.read::<Uuid>();
        let (xvc_encryption_key_id, r) = r.read::<[Uuid; 0xC0]>();
        let xvc_encryption_key_id = xvc_encryption_key_id
            .into_iter()
            .enumerate()
            .filter_map(|(i, id)| NonNilUuid::new(id).map(|id| (i, id)))
            .collect();

        let (description, r) = r.read::<Utf16LeLossy<typenum::U128>>();

        let (version, r) = r.read::<U32>();
        let (region_count, r) = r.read::<U32>();

        let (flags, r) = r.read::<XvcInfoFlags>();

        let (_paddingd1c, r) = r.read::<U16>();
        let (key_count, r) = r.read::<U16>();

        let (_unknownd20, r) = r.read::<U32>();
        let (initial_play_region_id, r) = r.read::<RegionId>();

        let (initial_play_offset, r) = r.read::<BytesParse<U64>>();
        let (file_time_created, r) = r.read::<Filetime>();

        let (preview_region_id, r) = r.read::<RegionId>();

        let (update_segment_count, r) = r.read::<U32>();
        let (preview_offset, r) = r.read::<BytesParse<U64>>();

        let (_unused_space, r) = r.read::<U64>();
        let (region_specifier_count, r) = r.read::<U32>();

        let initial_play_offset = initial_play_offset
            .to_page_index_aligned()
            .ok_or(Self::Error::InvalidInitialPlayOffset(initial_play_offset))?;

        let preview_offset = preview_offset
            .to_page_index_aligned()
            .ok_or(Self::Error::InvalidPreviewOffset(preview_offset))?;

        let (_reserved, r) = r.array::<0x54>();

        Ok((
            Self {
                content_id,
                xvc_encryption_key_id,
                description,
                version,
                region_count,
                flags,
                key_count,
                initial_play_region_id,
                initial_play_offset,
                file_time_created,
                preview_region_id,
                update_segment_count,
                preview_offset,
                region_specifier_count,
            },
            r,
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegionHeader {
    pub region_id: RegionId,
    pub key_id: u16,
    pub flags: RegionFlags,
    pub first_segment_index: u32,
    pub description: String,
    pub offset: Pages,
    pub length: Pages,
    pub hash: u64,
}

#[derive(Debug, Error)]
pub enum RegionHeaderParseError {
    #[error("invalid offset {0:?}: must be a multiple of page size ({PAGE_SIZE})")]
    InvalidOffset(Bytes),

    #[error("invalid length {0:?}: must be a multiple of page size ({PAGE_SIZE})")]
    InvalidLength(Bytes),
}

impl BinaryTryParse for RegionHeader {
    type Output = Self;
    type Size = typenum::U128;
    type Error = RegionHeaderParseError;

    fn try_parse<'a>(
        r: BytesReader<'a, Self::Size>,
    ) -> Result<(Self::Output, EmptyReader<'a>), Self::Error> {
        let (region_id, r) = r.read::<RegionId>();

        let (key_id, r) = r.read::<U16>();
        let (_padding6, r) = r.read::<U16>();

        let (flags, r) = r.read::<RegionFlags>();

        let (first_segment_index, r) = r.read::<U32>();
        let (description, r) = r.read::<Utf16LeLossy<typenum::U32>>();

        let (offset, r) = r.read::<BytesParse<U64>>();
        let (length, r) = r.read::<BytesParse<U64>>();

        let offset = offset
            .to_page_index_aligned()
            .ok_or(Self::Error::InvalidOffset(offset))?;

        let length = length
            .to_page_index_aligned()
            .ok_or(Self::Error::InvalidLength(length))?;

        let (hash, r) = r.read::<U64>();

        let (_unknown_68, r) = r.read::<U64>();
        let (_unknown_68, r) = r.read::<U64>();
        let (_unknown_78, r) = r.read::<U64>();

        Ok((
            Self {
                region_id,
                key_id,
                flags,
                first_segment_index,
                description,
                offset,
                length,
                hash,
            },
            r,
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateSegment {
    pub page_index: Pages,
    pub hash: u64,
}

impl BinaryParse for UpdateSegment {
    type Output = Self;
    type Size = typenum::U12;

    fn parse<'a>(r: BytesReader<'a, Self::Size>) -> (Self::Output, EmptyReader<'a>) {
        let (page_index, r) = r.read::<PagesParse<U32>>();
        let (hash, r) = r.read::<U64>();

        (Self { page_index, hash }, r)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawRegionSpecifier {
    pub region_id: RegionId,
    pub key: String,
    pub value: String,
}

impl BinaryParse for RawRegionSpecifier {
    type Output = Self;
    type Size = typenum::U392;

    fn parse<'a>(r: BytesReader<'a, Self::Size>) -> (Self::Output, EmptyReader<'a>) {
        let (region_id, r) = r.read::<RegionId>();
        let (_padding4, r) = r.read::<U32>();

        let (key, r) = r.read::<Utf16LeLossy<typenum::U64>>();
        let (value, r) = r.read::<Utf16LeLossy<typenum::U128>>();

        (
            Self {
                region_id,
                key,
                value,
            },
            r,
        )
    }
}
