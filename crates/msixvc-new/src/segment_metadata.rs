//! Parsing of `SegmentMetadata.bin` files.
//!
//! A `SegmentMetadata.bin` file consists of a header, a table of file entries
//! and a blob containing their paths. It doesn't contain the files' data or
//! offsets, but it's used to locate each file in the MSIXVC package without
//! the need to read the NTFS partition.
//!
//! [`SegmentMetadata::parse`] parses a `SegmentMetadata.bin` file into the
//! [`SegmentMetadata`] struct, and [`SegmentMetadata::read_from_user_data`]
//! can be used to read the file from the User Data region of an MSIXVC package.

mod errors;
mod models;

use errors::ParseErrorKind;
use models::*;

pub use errors::{ParseError, ReadError};

use crate::layout::{Bytes, Pages};
use crate::user_data::{UserData, file_paths};
use msixvc_common::parse::{BinaryParse, BinaryTryParse};

use indexmap::IndexMap;
use indexmap::map::Entry;
use tokio::io::{AsyncRead, AsyncSeek};
use uuid::Uuid;

/// A file entry in the `SegmentMetadata.bin` file.
///
/// Each file entry contains only the metadata about the file, including its
/// size and flags.
#[derive(Clone, Debug)]
pub struct SegmentFile {
    size: Bytes,
    flags: SegmentFlags,
}

impl SegmentFile {
    /// The size of the file, in bytes.
    pub fn size(&self) -> Bytes {
        self.size
    }

    /// The number of pages that this file occupies in the MSIXVC package.
    ///
    /// This is different from `Self::size().to_page_count()` because empty
    /// files still occupy a page in the MSIXVC package.
    pub fn pages(&self) -> Pages {
        self.size.to_page_count().max(Pages(1))
    }

    /// Whether the file should be kept encrypted on disk after extraction.
    pub fn keep_encrypted(&self) -> bool {
        self.flags.contains(SegmentFlags::KEEP_ENCRYPTED_ON_DISK)
    }
}

/// The parsed contents of a `SegmentMetadata.bin` file.
///
/// It contains the list of file entries in the MSIXVC package, which can be
/// accessed via [`Self::files`]. The list of files can be used to locate each
/// file in the package without the need to read the NTFS partition.
///
/// Use [`Self::parse`] to parse the `SegmentMetadata.bin` bytes, or
/// [`Self::read_from_user_data`] to read it from the User Data region of an
/// MSIXVC package.
#[derive(Clone, Debug)]
pub struct SegmentMetadata {
    pduid: Uuid,

    // An `IndexMap` is used to ensure at the type level that the paths are
    // unique, and to allow fast file lookup by path. The order of the files is
    // preserved.
    files: IndexMap<String, SegmentFile>,
}

fn get_at(data: &[u8], n: usize, len: usize) -> Result<&[u8], ParseError> {
    data.get(n..n.saturating_add(len))
        .ok_or(ParseErrorKind::Truncated)
        .map_err(Into::into)
}

impl SegmentMetadata {
    /// Parses a `SegmentMetadata.bin` file.
    pub fn parse(data: &[u8]) -> Result<Self, ParseError> {
        // Parse the header

        let (header_data, data) = data
            .split_at_checked(Header::SIZE)
            .ok_or(ParseErrorKind::Truncated)?;

        let header =
            Header::try_from_slice(header_data).map_err(ParseErrorKind::InvalidHeaderMagic)?;
        let num_segments = header.segment_count as usize;

        let (entries_table, data) = data
            .split_at_checked(num_segments * Segment::SIZE)
            .ok_or(ParseErrorKind::Truncated)?;

        let paths_blob = data
            .get(..header.file_paths_length as usize)
            .ok_or(ParseErrorKind::Truncated)?;

        // Parse the segment table and file paths

        let mut files: IndexMap<String, SegmentFile> = IndexMap::with_capacity(num_segments);

        for entry in entries_table.as_chunks::<{ Segment::SIZE }>().0 {
            let segment = Segment::from_slice(entry);
            let size = Bytes(segment.filesize);

            let path_bytes = get_at(
                paths_blob,
                segment.path_offset as usize,
                // Multiply by 2 because the length is measured in UTF-16 code
                // units (2 bytes each).
                segment.path_length as usize * 2,
            )?;

            let path = String::from_utf16le(path_bytes).map_err(ParseErrorKind::InvalidFilePath)?;

            // Check that the path is unique and append to the list.
            match files.entry(path) {
                Entry::Occupied(e) => {
                    // We only clone the `path` String on the error path.
                    // It can't be avoided because the new key is dropped on `Entry::Occupied`.
                    return Err(ParseErrorKind::DuplicatedPath(e.key().clone()).into());
                }
                Entry::Vacant(e) => e.insert(SegmentFile {
                    size,
                    flags: segment.flags,
                }),
            };
        }

        Ok(Self {
            pduid: header.pduid,
            files,
        })
    }

    /// Reads and parses `SegmentMetadata.bin` from the User Data region.
    ///
    /// # Errors
    ///
    /// Returns [`ReadError::MissingFileEntry`] if the file is not present,
    /// which is expected for older MSIXVC packages.
    pub async fn read_from_user_data<R: AsyncRead + AsyncSeek + Unpin>(
        reader: R,
        user_data: &UserData,
        user_data_offset: Bytes,
    ) -> Result<Self, ReadError> {
        let file_entry = user_data
            .get_file(file_paths::SEGMENT_METADATA)
            .ok_or(ReadError::MissingFileEntry)?;

        let bytes = file_entry.read_async(reader, user_data_offset).await?;

        // Parse the file in a blocking task, since it takes in the order of
        // milliseconds when there are thousands of files.

        tokio::task::spawn_blocking(move || Self::parse(&bytes))
            .await
            .expect("SegmentMetadata parse task panicked")
            .map_err(ReadError::ParseError)
    }
}

impl SegmentMetadata {
    /// The PDUID located in the header of the `SegmentMetadata.bin` file.
    pub fn pduid(&self) -> Uuid {
        self.pduid
    }

    /// The file entries, in order as stored in the `SegmentMetadata.bin` file.
    ///
    /// Iterates over `(path, file_entry)` tuples. When searching for a
    /// specific entry based on its path, use [`Self::get_file`] instead.
    pub fn files(&self) -> impl ExactSizeIterator<Item = (&str, &SegmentFile)> {
        self.files.iter().map(|(k, v)| (k.as_str(), v))
    }

    /// Gets a file entry based on its path.
    pub fn get_file(&self, path: &str) -> Option<&SegmentFile> {
        self.files.get(path)
    }
}
