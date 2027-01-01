use super::HashEntry;

use thiserror::Error;

#[derive(Debug, Error)]
#[error(
    r#"hash mismatch at page {page_index}:
  expected {expected:?},
  got {got:?}"#
)]
pub struct HashMismatch {
    pub page_index: usize,
    pub expected: HashEntry,
    pub got: HashEntry,
}

#[derive(Debug, Error)]
pub enum ReadError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Hash Tree verification failed: {0}")]
    HashMismatch(HashMismatch),
}
