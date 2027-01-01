use super::InvalidMagic;

use std::string::FromUtf16Error;

use thiserror::Error;

/// An error returned when the `SegmentMetadata.bin` file is malformed.
#[derive(Debug, Error)]
#[error(
    "SegmentMetadata.bin file is malformed:
{0}"
)]
pub struct ParseError(#[from] ParseErrorKind);

#[derive(Debug, Error)]
pub(super) enum ParseErrorKind {
    #[error("encountered an out-of-bounds offset or length while parsing")]
    Truncated,

    #[error(transparent)]
    InvalidHeaderMagic(InvalidMagic),

    #[error("a file path is not valid UTF-16: {0}")]
    InvalidFilePath(#[source] FromUtf16Error),

    #[error("found multiple files with the same path: {0}")]
    DuplicatedPath(String),
}

#[derive(Debug, Error)]
pub enum ReadError {
    #[error("SegmentMetadata.bin is missing from the User Data region")]
    MissingFileEntry,

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Failed to parse SegmentMetadata.bin file: {0}")]
    ParseError(ParseError),
}
