use super::{HeaderParseError, RegionHeaderParseError, RegionId};

use thiserror::Error;

/// An error returned when the XVC Info region is malformed.
#[derive(Debug, Error)]
#[error(
    "XVC Info region is malformed:
{0}"
)]
pub struct ParseError(#[from] ParseErrorKind);

#[derive(Debug, Error)]
pub(super) enum ParseErrorKind {
    #[error("invalid XvcInfo header: {0}")]
    XvcInfoParse(#[source] HeaderParseError),

    #[error("invalid RegionHeader: {0}")]
    RegionHeaderParse(#[source] RegionHeaderParseError),

    #[error("region {region_id:?} is not contiguous to the one prior")]
    NonContiguousRegion { region_id: RegionId },

    #[error("found multiple regions with the same id {region_id:?}")]
    DuplicatedRegion { region_id: RegionId },

    #[error(
        "update segment at index {index} doesn't have a page_index greater than the one before it"
    )]
    UnsortedSegment { index: usize },

    #[error("region specifier doesn't belong to any Region ID")]
    DanglingRegionSpecifier,
}

#[derive(Debug, Error)]
pub enum ReadError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Failed to parse XVC Info region: {0}")]
    ParseError(ParseError),
}

impl From<ParseErrorKind> for ReadError {
    fn from(value: ParseErrorKind) -> Self {
        Self::ParseError(ParseError(value))
    }
}
