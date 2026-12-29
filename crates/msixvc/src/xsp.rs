use crate::models::xsp::{XspHeader, XspPatchRecord};

use parse_exact::AsyncReadBinary;
use tokio::io::{AsyncRead, AsyncSeek, AsyncSeekExt, BufReader};

pub struct XspFile {
    pub header: XspHeader,
    pub entries: Vec<XspPatchRecord>,
}

impl XspFile {
    pub async fn parse_file<Reader>(file: Reader) -> Result<Self, Box<dyn std::error::Error>>
    where
        Reader: AsyncRead + AsyncSeek + Unpin,
    {
        let mut file = BufReader::new(file);
        let header = file.try_read_binary::<XspHeader>().await??;

        let mut entries = Vec::with_capacity(header.record_count as usize);
        file.seek(std::io::SeekFrom::Start(header.page_size as u64))
            .await?;

        for _ in 0..header.record_count {
            let record = file.try_read_binary::<XspPatchRecord>().await??;
            entries.push(record);
        }

        Ok(Self { header, entries })
    }
}
