//! Parsing of the User Data region.
//!
//! The MSIXVC User Data region consists of a header, a table of Package Files
//! and their data. [`UserData::read`] can be used to read the region's header
//! and file list into the [`UserData`] struct, which allows listing the files.
//! Then, each [`FileEntry`] can be used to read the file's data via
//! [`FileEntry::read_async`].
//!
//! To get a specific file, pass its path to [`UserData::get_file`]. The
//! [`file_paths`] module has constants for some well-known paths.

mod errors;
mod models;

use errors::ParseErrorKind;
use models::*;

pub use errors::{ParseError, ReadError};

use crate::layout::Bytes;
use msixvc_common::parse::BinaryParse;

use std::io::SeekFrom;

use indexmap::IndexMap;
use indexmap::map::Entry;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeek, AsyncSeekExt};

/// Known paths of [`FileEntry`] entries.
///
/// To be used as the `path` in [`UserData::get_file`].
pub mod file_paths {
    pub const P7X: &str = "P7X";
    pub const APP_MANIFEST: &str = "appxmanifest.xml";
    pub const MICROSOFT_GAME_CONFIG: &str = "MicrosoftGame.config";
    pub const RESOURCES_PRI: &str = "Resources.pri";
    pub const SUMMARY: &str = "Summary.json";
    pub const METADATA: &str = "Metadata.json";
    pub const SEGMENT_METADATA: &str = "SegmentMetadata.bin";
}

/// An entry in the Package Files list.
///
/// The file data can be extracted by calling [`Self::read_async`].
#[derive(Clone, Debug)]
pub struct FileEntry {
    /// Offset of the file data in bytes, relative to the start of the User
    /// Data region.
    offset: u32,

    /// Size of the file data, in bytes.
    size: u32,
}

impl FileEntry {
    /// Reads the file data of the [`FileEntry`] from the provided `reader`.
    ///
    /// `reader` must cover the whole MSIXVC file, and `user_data_offset`
    /// should point to the absolute byte offset of the User Data region within
    /// the reader.
    pub async fn read_async<R: AsyncRead + AsyncSeek + Unpin>(
        &self,
        mut reader: R,
        user_data_offset: Bytes,
    ) -> std::io::Result<Vec<u8>> {
        // Seek to the start of the file data.
        reader
            .seek(SeekFrom::Start(user_data_offset.0 + self.offset as u64))
            .await?;

        // Read the whole contents of the file into the buffer.
        let mut buf = vec![0u8; self.size as usize];
        reader.read_exact(&mut buf).await?;

        Ok(buf)
    }
}

impl FileEntry {
    /// The byte offset of the file data, relative to the start of the User
    /// Data region.
    pub fn offset(&self) -> u32 {
        self.offset
    }

    /// The size of the file, in bytes.
    pub fn size(&self) -> u32 {
        self.size
    }
}

/// The User Data region's package name and list of file entries.
///
/// The region consists of a header, a table of Package Files and their data.
/// Use [`Self::read`] to parse the header and file list.
///
/// Use [`Self::get_file`] to obtain a specific [`FileEntry`] based on its
/// path, or [`Self::files`] to iterate over all the entries. Then, each
/// entry's data can be read via [`FileEntry::read_async`].
///
/// The package name stored in the header can be accessed through
/// [`Self::package_name`].
#[derive(Clone, Debug)]
pub struct UserData {
    package_name: String,
    files: IndexMap<String, FileEntry>,
}

impl UserData {
    /// Reads the User Data region's header and file table.
    ///
    /// The `reader` must be positioned at the start of the User Data region.
    pub async fn read<R: AsyncRead + Unpin>(mut reader: R) -> Result<Self, ReadError> {
        let header = {
            let mut buf = Header::buffer();
            reader.read_exact(&mut buf).await?;
            Header::from_array(&buf)
        };

        let files_header = {
            let mut buf = PackageFilesHeader::buffer();
            reader.read_exact(&mut buf).await?;
            PackageFilesHeader::from_array(&buf)
        };

        let mut files: IndexMap<String, FileEntry> =
            IndexMap::with_capacity(files_header.file_count as usize);
        let mut buf = PackageFileEntry::buffer();

        for _ in 0..files_header.file_count {
            reader.read_exact(&mut buf).await?;
            let entry = PackageFileEntry::from_array(&buf);

            // Add `header.length` to make the offset relative to the start of
            // the User Data region.
            let offset = entry
                .offset
                .checked_add(header.length)
                .ok_or(ParseErrorKind::OverflowingEntryOffset(entry.offset))?;

            // Check that the path is unique and append to the list.
            match files.entry(entry.file_path) {
                Entry::Occupied(e) => {
                    // We only clone the `path` String on the error path.
                    // It can't be avoided because the new key is dropped on `Entry::Occupied`.
                    return Err(ParseErrorKind::DuplicatedPath(e.key().clone()).into());
                }
                Entry::Vacant(e) => e.insert(FileEntry {
                    offset,
                    size: entry.size,
                }),
            };
        }

        Ok(Self {
            package_name: files_header.package_full_name,
            files,
        })
    }
}

impl UserData {
    pub fn package_name(&self) -> &str {
        &self.package_name
    }

    /// The file entries, in order as stored in the User Data header.
    ///
    /// Iterates over `(path, file_entry)` tuples. When searching for a
    /// specific entry based on its path, use [`Self::get_file`] instead.
    pub fn files(&self) -> impl ExactSizeIterator<Item = (&str, &FileEntry)> {
        self.files.iter().map(|(k, v)| (k.as_str(), v))
    }

    /// Obtains the [`FileEntry`] for the given `path`.
    ///
    /// The `path` can be one of the well-known paths from [`file_paths`].
    pub fn get_file(&self, path: &str) -> Option<&FileEntry> {
        self.files.get(path)
    }
}
