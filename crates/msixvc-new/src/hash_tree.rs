//! Parsing of the Hash Tree.
//!
//! A multi-level Merkle hash tree of SHA-256 hashes truncated to 24 bytes.
//! More information about the layout of the hash tree can be found on the
//! [`HashTreeLayout`] and [`LevelLayout`] docs.

mod errors;

use errors::{HashMismatch, ReadError};

use crate::layout::{PAGE_SIZE, Pages};

use sha2::digest::array::Array;
use sha2::{Digest, Sha256};
use tokio::io::{self, AsyncRead, AsyncReadExt};

pub const HASH_ENTRY_LENGTH: usize = 0x18;
pub const HASH_ENTRIES_IN_PAGE: u32 = (PAGE_SIZE / HASH_ENTRY_LENGTH) as u32;

type HashEntry = [u8; HASH_ENTRY_LENGTH];
type Page = [u8; PAGE_SIZE];

fn hash_page(page: &Page) -> HashEntry {
    Sha256::digest(page).split::<typenum::U24>().0.0
}

/// Splits a HashTree page into its hash entries.
fn page_as_entries(page: &Page) -> &[HashEntry; HASH_ENTRIES_IN_PAGE as usize] {
    page.as_chunks::<HASH_ENTRY_LENGTH>()
        .0
        .try_into()
        .expect("obtaining 170 24-byte hash entries from a 4096-byte page is infallible")
}

/// The layout of a hash tree level.
///
/// Each hash tree level contains the hashes of the pages of the level below it.
/// For the level 0 it contains the hashes of the pages of the actual data.
///
/// Because the size of each hash entry (24 bytes) is not divisible by
/// `PAGE_SIZE`, the last 16 bytes of each page are zeroes. For that reason,
/// not all the hashes in the same level are consecutive, but stored in "runs"
/// of up to 170 hash entries.
#[derive(Clone, Copy, Debug)]
pub struct LevelLayout {
    /// The number of pages that the level occupies.
    pages: Pages,
    /// The number of hash entries stored in this hash tree level, which is
    /// equal to the number of pages that the hash tree level covers.
    entries: Pages,
}

impl LevelLayout {
    fn new(hashed_pages: Pages) -> LevelLayout {
        Self {
            pages: Pages(hashed_pages.0.div_ceil(HASH_ENTRIES_IN_PAGE)),
            entries: hashed_pages,
        }
    }
}

/// [`HashTreeLayout`] describes the layout of the hash tree of an `MSIXVC`
/// file.
///
/// The hash tree is used in order to verify the integrity of the remaining
/// regions of the file. The hash tree levels are stored in order from 3 to 0,
/// but the levels before 0 are optional. There's no padding between each level.
///
/// See [`LevelLayout`] for how each level is stored.
#[derive(Clone, Debug)]
pub struct HashTreeLayout {
    /// The hash tree levels as stored in the package, from the top-most one to
    /// level 0.
    levels: Vec<LevelLayout>,
}

impl HashTreeLayout {
    pub fn new(mut hashed_pages: Pages) -> Self {
        // There's at most 4 levels (from L3 to L0).
        let mut levels = Vec::with_capacity(4);

        loop {
            let layout = LevelLayout::new(hashed_pages);
            hashed_pages = layout.pages;
            levels.push(layout);

            // If the current level only occupies one page, then its hash is
            // stored directly in the header.
            if hashed_pages <= Pages(1) {
                break;
            }
        }

        // The levels are stored from L3 to L0 in the package.
        levels.reverse();

        Self { levels }
    }

    pub fn total_pages(&self) -> Pages {
        self.levels.iter().fold(Pages(0), |acc, l| acc + l.pages)
    }

    /// Returns L0 and the levels above it, in order top-most first.
    fn split_l0(&self) -> (&LevelLayout, &[LevelLayout]) {
        self.levels
            .split_last()
            .expect("there is always L0 (ensured at HashTreeLayout::new)")
    }
}

struct HashTreeLevel {
    hashes: Box<[HashEntry]>,
}

impl HashTreeLevel {
    /// Imaginary level created by the single top-level hash.
    fn top(top_hash: &[u8; 32]) -> Self {
        // The top hash is 32 bytes, so it requires special handling.
        // But... we can just truncate it to 24 bytes, security is the same.
        let top_hash = Array::<u8, typenum::U32>::cast_from_core(top_hash)
            .split_ref::<typenum::U24>()
            .0
            .0;

        Self {
            hashes: Box::new([top_hash]),
        }
    }
}

struct HashTreeLevelRaw {
    pages: Box<[Page]>,
    num_hashes: Pages,
}

impl HashTreeLevelRaw {
    async fn read<R: AsyncRead + Unpin>(mut reader: R, layout: &LevelLayout) -> io::Result<Self> {
        let mut pages = vec![[0u8; PAGE_SIZE]; layout.pages.0 as usize].into_boxed_slice();
        reader.read_exact(pages.as_flattened_mut()).await?;
        Ok(HashTreeLevelRaw {
            pages,
            num_hashes: layout.entries,
        })
    }

    /// Verifies `self.pages` against the previous hash tree level.
    ///
    /// # Panics
    ///
    /// If `previous_level` doesn't have one hash per page in `self.pages`.
    fn verify(&self, previous_level: &HashTreeLevel) -> Result<(), HashMismatch> {
        assert_eq!(self.pages.len(), previous_level.hashes.len());

        self.pages
            .iter()
            .map(hash_page)
            .zip(&previous_level.hashes)
            .enumerate()
            .try_for_each(|(page_index, (got, &expected))| {
                if expected == got {
                    Ok(())
                } else {
                    Err(HashMismatch {
                        page_index,
                        expected,
                        got,
                    })
                }
            })
    }

    fn collect_hashes(&self) -> HashTreeLevel {
        let hashes = self
            .pages
            .iter()
            .flat_map(page_as_entries)
            .take(self.num_hashes.0 as usize)
            .copied()
            .collect();

        HashTreeLevel { hashes }
    }
}

pub async fn read_hash_tree<R: AsyncRead + Unpin>(
    mut reader: R,
    hashed_pages: Pages,
    top_hash: &[u8; 32],
) -> Result<Box<[HashEntry]>, ReadError> {
    let tree_layout = HashTreeLayout::new(hashed_pages);
    let (l0_layout, upper) = tree_layout.split_l0();

    // Let's read and verify L1 into memory.
    // For that, we need to start from the top-most and go down until L1.

    let l1 = {
        let mut previous_level = HashTreeLevel::top(top_hash);

        for level_layout in upper {
            let level_pages = HashTreeLevelRaw::read(&mut reader, level_layout).await?;

            // Do the hashing in a blocking task.

            previous_level =
                tokio::task::spawn_blocking(move || -> Result<HashTreeLevel, HashMismatch> {
                    level_pages.verify(&previous_level)?;
                    Ok(level_pages.collect_hashes())
                })
                .await
                .expect("HashTreeLevel verify task panicked")
                .map_err(ReadError::HashMismatch)?;
        }

        previous_level
    };

    // TODO: return a reader over L0
    let _ = l0_layout;
    Ok(l1.hashes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_single_hashed_page() {
        // Even when there's a single hashed page, the level 0 tree level
        // must contain an entry.
        let layout = HashTreeLayout::new(Pages(1));
        assert_eq!(layout.levels.len(), 1);
        assert_eq!(layout.levels[0].pages, Pages(1));
    }

    #[test]
    fn test_level0_boundary() {
        // While there's less than `HASH_ENTRIES_IN_PAGE` pages, it fits within
        // a single level 0 page, so the level 1 hash tree is not needed.
        let layout = HashTreeLayout::new(Pages(HASH_ENTRIES_IN_PAGE));
        assert_eq!(layout.levels.len(), 1);
        assert_eq!(layout.levels[0].pages, Pages(1));

        // If there's more than `HASH_ENTRIES_IN_PAGE` pages, it won't fit
        // within a single level 0 page.
        let layout = HashTreeLayout::new(Pages(HASH_ENTRIES_IN_PAGE + 1));
        assert_eq!(layout.levels.len(), 2);
        assert_eq!(layout.levels[0].pages, Pages(1)); // L1
        assert_eq!(layout.levels[1].pages, Pages(2)); // L0
    }
}
