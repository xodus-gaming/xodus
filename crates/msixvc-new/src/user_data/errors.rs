use thiserror::Error;

/// An error returned when the User Data region is malformed.
#[derive(Debug, Error)]
#[error(
    "User Data region is malformed:
{0}"
)]
pub struct ParseError(#[from] ParseErrorKind);

#[derive(Debug, Error)]
pub(super) enum ParseErrorKind {
    #[error("found multiple files with the same path: {0}")]
    DuplicatedPath(String),

    #[error("overflowing entry offset: {0}")]
    OverflowingEntryOffset(u32),
}

#[derive(Debug, Error)]
pub enum ReadError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Failed to parse User Data region: {0}")]
    ParseError(ParseError),
}

impl From<ParseErrorKind> for ReadError {
    fn from(value: ParseErrorKind) -> Self {
        Self::ParseError(ParseError(value))
    }
}
