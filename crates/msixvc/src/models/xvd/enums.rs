use std::convert::Infallible;

use num_enum::{FromPrimitive, IntoPrimitive, TryFromPrimitive};
use parse_exact::byteorder::little_endian::*;
use parse_exact::{BinaryParse, BytesReader, EmptyReader, typenum};

// These enums are `repr(u8)`, but they implement `BinaryParse` for a size of
// 4 bytes because they are stored as u32 on the wire.

#[derive(Debug, Clone, Copy, PartialEq, Eq, TryFromPrimitive)]
#[repr(u8)]
pub enum XvdType {
    Fixed = 0,
    Dynamic = 1,
}

impl BinaryParse for XvdType {
    type Size = typenum::U4;
    type Output = Self;
    type Error = <Self as TryFrom<u8>>::Error;

    fn parse<'a>(
        r: BytesReader<'a, Self::Size>,
    ) -> Result<(Self::Output, EmptyReader<'a>), Self::Error> {
        let (val, r) = r.read::<U32>();
        Self::try_from(val as u8).map(|val| (val, r))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, TryFromPrimitive)]
#[repr(u8)]
pub enum XvdContentType {
    Data = 0,
    Title = 1,
    SystemOS = 2,
    EraOS = 3,
    Scratch = 4,
    ResetData = 5,
    Application = 6,
    HostOS = 7,
    X360STFS = 8,
    X360FATX = 9,
    X360GDFX = 0xA,
    Updater = 0xB,
    OfflineUpdater = 0xC,
    Template = 0xD,
    MteHost = 0xE,
    MteApp = 0xF,
    MteTitle = 0x10,
    MteEraOS = 0x11,
    EraTools = 0x12,
    SystemTools = 0x13,
    SystemAux = 0x14,
    AcousticModel = 0x15,
    SystemCodecsVolume = 0x16,
    QasltPackage = 0x17,
    AppDlc = 0x18,
    TitleDlc = 0x19,
    UniversalDlc = 0x1A,
    SystemDataVolume = 0x1B,
    TestVolume = 0x1C,
    HardwareTestVolume = 0x1D,
    KioskContent = 0x1E,
    HostProfiler = 0x20,
    Uwa = 0x21,
    Unknown22 = 0x22,
    Unknown23 = 0x23,
    Unknown24 = 0x24,
    ServerAgent = 0x25,
}

impl BinaryParse for XvdContentType {
    type Size = typenum::U4;
    type Output = Self;
    type Error = <Self as TryFrom<u8>>::Error;

    fn parse<'a>(
        r: BytesReader<'a, Self::Size>,
    ) -> Result<(Self::Output, EmptyReader<'a>), Self::Error> {
        let (val, r) = r.read::<U32>();
        Self::try_from(val as u8).map(|val| (val, r))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, FromPrimitive, IntoPrimitive)]
#[repr(u32)]
pub enum XvcRegionId {
    MetadataXvc = 0x40000001,
    MetadataFilesystem = 0x40000002,
    Unknown = 0x40000003,
    EmbeddedXvd = 0x40000004,
    Header = 0x40000005,
    MutableData = 0x40000006,
    #[num_enum(catch_all)]
    Other(u32),
}

impl XvcRegionId {
    pub fn to_le_bytes(self) -> [u8; 4] {
        Into::<u32>::into(self).to_le_bytes()
    }
}

impl BinaryParse for XvcRegionId {
    type Size = typenum::U4;
    type Output = Self;
    type Error = Infallible;

    fn parse<'a>(
        r: BytesReader<'a, Self::Size>,
    ) -> Result<(Self::Output, EmptyReader<'a>), Self::Error> {
        let (val, r) = r.read::<U32>();
        Ok((Self::from(val), r))
    }
}
