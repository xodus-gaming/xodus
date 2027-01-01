use msixvc_common::parse::byteorder::little_endian::*;
use msixvc_common::parse::structs::Utf16LeLossy;
use msixvc_common::parse::{BinaryParse, BytesReader, EmptyReader};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub length: u32,
    pub version: u32,
    pub t: u32,
}

impl BinaryParse for Header {
    type Output = Self;
    type Size = typenum::U16;

    fn parse<'a>(r: BytesReader<'a, Self::Size>) -> (Self::Output, EmptyReader<'a>) {
        let (length, r) = r.read::<U32>();
        let (version, r) = r.read::<U32>();
        let (t, r) = r.read::<U32>();
        let (_unknown, r) = r.read::<U32>();

        if length as usize != Self::SIZE {
            tracing::error!(
                length,
                expected = Self::SIZE,
                "XvdUserDataHeader length mismatch"
            );
        }

        if t != 0 {
            tracing::error!(t, "XvdUserDataHeader t != 0");
        }

        (Self { length, version, t }, r)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageFilesHeader {
    pub version: u32,
    pub package_full_name: String,
    pub file_count: u32,
}

impl BinaryParse for PackageFilesHeader {
    type Output = Self;
    type Size = typenum::U528;

    fn parse<'a>(r: BytesReader<'a, Self::Size>) -> (Self::Output, EmptyReader<'a>) {
        let (version, r) = r.read::<U32>();
        let (package_full_name, r) = r.read::<Utf16LeLossy<typenum::U260>>();
        let (file_count, r) = r.read::<U32>();

        (
            Self {
                version,
                package_full_name,
                file_count,
            },
            r,
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageFileEntry {
    pub file_path: String,
    pub size: u32,
    pub offset: u32,
}

impl BinaryParse for PackageFileEntry {
    type Output = Self;
    type Size = typenum::U528;

    fn parse<'a>(r: BytesReader<'a, Self::Size>) -> (Self::Output, EmptyReader<'a>) {
        let (file_path, r) = r.read::<Utf16LeLossy<typenum::U260>>();
        let (size, r) = r.read::<U32>();
        let (offset, r) = r.read::<U32>();

        (
            Self {
                file_path,
                size,
                offset,
            },
            r,
        )
    }
}
