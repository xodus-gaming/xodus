use crate::hash_tree::HashTreeLayout;
use crate::header::models::XvdHeader;
use crate::layout::{Bytes, PAGE_SIZE, Pages};

use std::io::SeekFrom;

use tokio::io::{AsyncSeek, AsyncSeekExt};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XvdSection {
    start: Pages,
    len: Bytes,
}

impl XvdSection {
    pub fn start(self) -> Pages {
        self.start
    }

    pub fn len(self) -> Bytes {
        self.len
    }

    /// Seeks `reader`, which must cover the whole MSIXVC file, to the start of
    /// the section.
    pub fn seek_reader<R: AsyncSeek + Unpin>(
        self,
        reader: &mut R,
    ) -> impl Future<Output = std::io::Result<u64>> {
        reader.seek(SeekFrom::Start(self.start.to_bytes().0))
    }
}

/// [`XvdLayout`] describes the layout of an `MSIXVC` file.
///
/// Each section is directly consecutive to the next one, and it is guaranteed
/// that no sections overlap. The sections are, in order:
///
/// 1. [`Self::header`]
/// 2. [`Self::embedded_xvd`]
/// 3. [`Self::mutable_data`]
/// 4. [`Self::hash_tree`]: its layout can be accessed via [`Self::hash_tree_layout`]
/// 5. [`Self::user_data`]
/// 6. [`Self::xvc_info`]
/// 7. [`Self::dynamic_header`]
/// 8. [`Self::drive_data`]
#[derive(Clone, Debug)]
pub struct XvdLayout {
    // It is guaranteed that no sections overlap.
    header: XvdSection,
    embedded_xvd: XvdSection,
    mutable_data: XvdSection,
    hash_tree: XvdSection,
    hash_tree_layout: HashTreeLayout,
    user_data: XvdSection,
    xvc_info: XvdSection,
    dynamic_header: XvdSection,
    drive_data: XvdSection,
}

impl XvdLayout {
    pub fn header(&self) -> XvdSection {
        self.header
    }

    pub fn embedded_xvd(&self) -> XvdSection {
        self.embedded_xvd
    }

    pub fn mutable_data(&self) -> XvdSection {
        self.mutable_data
    }

    pub fn hash_tree(&self) -> XvdSection {
        self.hash_tree
    }

    pub fn hash_tree_layout(&self) -> &HashTreeLayout {
        &self.hash_tree_layout
    }

    pub fn user_data(&self) -> XvdSection {
        self.user_data
    }

    pub fn xvc_info(&self) -> XvdSection {
        self.xvc_info
    }

    pub fn dynamic_header(&self) -> XvdSection {
        self.dynamic_header
    }

    pub fn drive_data(&self) -> XvdSection {
        self.drive_data
    }
}

impl XvdHeader {
    pub fn number_of_hashed_pages(&self) -> Pages {
        self.user_data_length.to_page_count()
            + self.xvc_data_length.to_page_count()
            + self.dynamic_header_length.to_page_count()
            + self.drive_size.to_page_count()
    }

    pub fn layout(&self) -> XvdLayout {
        let mut current_page = Pages(0);
        let mut next_section = |len: Bytes| -> XvdSection {
            let section = XvdSection {
                start: current_page,
                len,
            };
            current_page += len.to_page_count();
            section
        };

        // Calculate the layout of the hash tree first because it's the only
        // section whose length can't be accessed directly, but has to be
        // calculated.
        let hash_tree_layout = HashTreeLayout::new(self.number_of_hashed_pages());

        let header_section = next_section(Bytes(PAGE_SIZE as u64 * 3));
        let embedded_xvd = next_section(self.embedded_xvd_length);
        let mutable_data = next_section(self.mutable_page_count.to_bytes());
        let hash_tree = next_section(hash_tree_layout.total_pages().to_bytes());
        let user_data = next_section(self.user_data_length);
        let xvc_info = next_section(self.xvc_data_length);
        let dynamic_header = next_section(self.dynamic_header_length);
        let drive_data = next_section(self.drive_size);

        XvdLayout {
            header: header_section,
            embedded_xvd,
            mutable_data,
            hash_tree,
            hash_tree_layout,
            user_data,
            xvc_info,
            dynamic_header,
            drive_data,
        }
    }
}
