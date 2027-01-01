mod errors;
mod models;

use errors::ParseErrorKind;
use models::*;

pub use errors::{ParseError, ReadError};
pub use models::{RegionFlags, RegionId, UpdateSegment};

use crate::layout::Pages;
use msixvc_common::parse::{BinaryParse, BinaryTryParse};

use indexmap::IndexMap;
use indexmap::map::Entry;
use jiff::Timestamp;
use tokio::io::{AsyncRead, AsyncReadExt};
use uuid::{NonNilUuid, Uuid};

/// Encryption information of an XVC Region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegionEncryption {
    Unencrypted,
    Encrypted {
        /// The UUID of the CIK that encrypts the region.
        key_id: NonNilUuid,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegionSpecifier {
    key: String,
    value: String,
}

impl From<RawRegionSpecifier> for RegionSpecifier {
    fn from(value: RawRegionSpecifier) -> Self {
        Self {
            key: value.key,
            value: value.value,
        }
    }
}

impl RegionSpecifier {
    pub fn key(&self) -> &str {
        &self.key
    }

    pub fn value(&self) -> &str {
        &self.value
    }
}

#[derive(Clone, Debug)]
pub struct XvcRegion {
    encryption: RegionEncryption,
    specifiers: Vec<RegionSpecifier>,

    offset: Pages,
    length: Pages,

    description: String,

    flags: RegionFlags,
    first_segment_index: Option<u32>,
}

impl XvcRegion {
    pub fn encryption(&self) -> RegionEncryption {
        self.encryption
    }

    pub fn specifiers(&self) -> &[RegionSpecifier] {
        &self.specifiers
    }

    pub fn offset(&self) -> Pages {
        self.offset
    }

    pub fn length(&self) -> Pages {
        self.length
    }

    pub fn description(&self) -> &str {
        &self.description
    }

    pub fn flags(&self) -> RegionFlags {
        self.flags
    }

    pub fn first_segment_index(&self) -> Option<u32> {
        self.first_segment_index
    }
}

#[derive(Clone, Debug)]
pub struct XvcInfo {
    content_id: Uuid,
    description: String,
    _flags: XvcInfoFlags,
    file_time_created: Timestamp,

    initial_play_region_id: RegionId,
    initial_play_offset: Pages,

    preview_region_id: RegionId,
    preview_offset: Pages,

    // The segments are stored in strictly increasing order by page index.
    update_segments: Box<[UpdateSegment]>,

    // All regions are contiguous.
    // An `IndexMap` is used to ensure at the type level that there's no
    // duplicated region IDs, and to allow fast region lookup by ID. The order
    // of the regions is preserved.
    regions: IndexMap<RegionId, XvcRegion>,
}

impl XvcInfo {
    pub async fn read<R: AsyncRead + Unpin>(mut reader: R) -> Result<Self, ReadError> {
        let header = {
            let mut buf = Header::buffer();
            reader.read_exact(&mut buf).await?;
            Header::try_from_array(&buf).map_err(ParseErrorKind::XvcInfoParse)?
        };

        // Read region headers.

        let mut regions: IndexMap<RegionId, XvcRegion> =
            IndexMap::with_capacity(header.region_count as usize);
        let mut buf = RegionHeader::buffer();
        let mut last_page_offset = Pages(0);

        for _ in 0..header.region_count {
            reader.read_exact(&mut buf).await?;
            let RegionHeader {
                region_id,
                key_id,
                flags,
                first_segment_index,
                description,
                offset,
                length,
                hash: _,
            } = RegionHeader::try_from_array(&buf).map_err(ParseErrorKind::RegionHeaderParse)?;

            // Check that a region with the same ID doesn't already exist.
            let Entry::Vacant(e) = regions.entry(region_id) else {
                return Err(ParseErrorKind::DuplicatedRegion { region_id }.into());
            };

            // Check that all regions are contiguous.
            if offset != last_page_offset {
                return Err(ParseErrorKind::NonContiguousRegion { region_id }.into());
            }
            last_page_offset += length;

            // Obtain the CIK GUID from the key index.
            let encryption = match header.xvc_encryption_key_id.get(&(key_id as usize)) {
                None => RegionEncryption::Unencrypted,
                Some(&key_id) => RegionEncryption::Encrypted { key_id },
            };

            e.insert(XvcRegion {
                encryption,
                flags,
                // If the segment index doesn't represent a real index it will
                // get cleared later, after parsing the update segments.
                first_segment_index: Some(first_segment_index),
                description,
                offset,
                length,
                specifiers: Vec::new(),
            });
        }

        // Read update segments.

        let update_segments = {
            let mut segments = Vec::with_capacity(header.update_segment_count as usize);
            let mut buf = UpdateSegment::buffer();
            // The first update segment can't be at page index 0 because the
            // header is placed there, so it's correct to start with `Pages(0)`.
            let mut last_segment_page_index = Pages(0);

            for index in 0..header.update_segment_count as usize {
                reader.read_exact(&mut buf).await?;
                let entry = UpdateSegment::from_array(&buf);

                // Each segment must have a page index greater than the previous one.
                if entry.page_index <= last_segment_page_index {
                    return Err(ParseErrorKind::UnsortedSegment { index }.into());
                }
                last_segment_page_index = entry.page_index;

                segments.push(entry);
            }

            segments.into_boxed_slice()
        };

        // Clear the segment index of the regions with an invalid one.
        for r in regions.values_mut() {
            if let Some(segment_index) = r.first_segment_index.take()
                && let Some(segment) = update_segments.get(segment_index as usize)
                && segment.page_index == r.offset
            {
                r.first_segment_index = Some(segment_index);
            }
        }

        // Read region specifiers.

        let mut buf = RawRegionSpecifier::buffer();

        for _ in 0..header.region_specifier_count {
            reader.read_exact(&mut buf).await?;
            let entry = RawRegionSpecifier::from_array(&buf);

            if let Some(region) = regions.get_mut(&entry.region_id) {
                region.specifiers.push(entry.into());
            } else {
                return Err(ParseErrorKind::DanglingRegionSpecifier.into());
            }
        }

        Ok(XvcInfo {
            content_id: header.content_id,
            description: header.description,
            _flags: header.flags,
            file_time_created: header.file_time_created,

            initial_play_region_id: header.initial_play_region_id,
            initial_play_offset: header.initial_play_offset,

            preview_region_id: header.preview_region_id,
            preview_offset: header.preview_offset,

            update_segments,
            regions,
        })
    }
}

impl XvcInfo {
    pub fn content_id(&self) -> Uuid {
        self.content_id
    }

    pub fn description(&self) -> &str {
        &self.description
    }

    pub fn file_time_created(&self) -> Timestamp {
        self.file_time_created
    }

    pub fn update_segments(&self) -> &[UpdateSegment] {
        &self.update_segments
    }

    pub fn regions(&self) -> impl ExactSizeIterator<Item = (RegionId, &XvcRegion)> {
        self.regions.iter().map(|(&k, v)| (k, v))
    }

    pub fn get_region(&self, region_id: &RegionId) -> Option<&XvcRegion> {
        self.regions.get(region_id)
    }
}
