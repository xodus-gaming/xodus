use std::collections::HashMap;
use std::io::{Read, Seek};

use ntfs::structured_values::{NtfsFileName, NtfsFileNamespace};
use ntfs::{KnownNtfsFileRecordNumber, Ntfs, NtfsAttributeType, NtfsError};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NtfsStreamLayoutReport {
    pub path: String,
    pub offset: u64,
    pub length: u64,
}

// Cache the Master File Table block to avoid backward seeks
struct MftBuffered<T: Read + Seek> {
    parent: T,
    offset: u64,
    last_seek: Option<u64>,
    buffer: [u8; 4096],
}

impl<T: Read + Seek> Read for MftBuffered<T> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.last_seek.take().is_some() {
            buf.copy_from_slice(&self.buffer);
            Ok(self.buffer.len())
        } else {
            self.parent.read(buf)
        }
    }
}

impl<T: Read + Seek> Seek for MftBuffered<T> {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        match pos {
            std::io::SeekFrom::Start(off) if self.offset == off => {
                self.last_seek = Some(off);
                Ok(off)
            }
            _ => {
                self.last_seek = None;
                self.parent.seek(pos)
            }
        }
    }
}

pub fn collect_ntfs_stream_layouts<T>(fs: &mut T) -> ntfs::Result<Vec<NtfsStreamLayoutReport>>
where
    T: Read + Seek,
{
    fs.rewind()?;
    let ntfs = Ntfs::new(fs)?;
    let Some(mft_pos) = ntfs.mft_position().value() else {
        return Err(NtfsError::Io(std::io::Error::other("missing mft position")));
    };
    let mft_pos = mft_pos.get();
    let mut mftbuffered = MftBuffered {
        parent: fs,
        last_seek: None,
        offset: mft_pos,
        buffer: [0u8; 4096],
    };
    mftbuffered.parent.seek(std::io::SeekFrom::Start(mft_pos))?;
    mftbuffered.parent.read_exact(&mut mftbuffered.buffer)?;
    let fs = &mut mftbuffered;

    let mut reports = Vec::new();
    let mut folders: HashMap<u64, String> = HashMap::new();

    for i in KnownNtfsFileRecordNumber::Extend as u64 + 1..u64::MAX {
        let f = match ntfs.file(fs, i) {
            Ok(f) => f,
            // Alternatively somehow query the table length
            Err(NtfsError::InvalidFileRecordNumber {
                file_record_number: _,
            }) => break,
            Err(r) => Err(r)?,
        };
        let ra = f.attributes_raw();
        let mut file_name = None;
        let mut fallback_file_name = None;
        let mut data = None;
        for a in ra {
            let a = a?;
            match a.ty()? {
                NtfsAttributeType::FileName => {
                    let fn_attr: NtfsFileName = a.structured_value(fs)?;
                    match fn_attr.namespace() {
                        NtfsFileNamespace::Win32 | NtfsFileNamespace::Win32AndDos => {
                            file_name = Some((
                                fn_attr.parent_directory_reference().file_record_number(),
                                fn_attr.name().to_string_lossy(),
                            ))
                        }
                        _ => {
                            fallback_file_name = Some((
                                fn_attr.parent_directory_reference().file_record_number(),
                                fn_attr.name().to_string_lossy(),
                            ))
                        }
                    }
                }
                NtfsAttributeType::Data => {
                    let v = a.value(fs)?;
                    if let Some(d) = v.data_position().value() {
                        data = Some((d.get(), v.len()));
                    }
                }
                _ => {}
            }
        }
        if file_name.is_none() {
            file_name = fallback_file_name;
        }
        let Some((parent_id, file_name)) = file_name else {
            continue;
        };
        let full_path = {
            if parent_id == KnownNtfsFileRecordNumber::RootDirectory as u64 {
                file_name
            } else {
                folders.get(&parent_id).map_or_else(
                    || format!("{}\\{}", parent_id, file_name),
                    |p| format!("{}\\{}", p, file_name),
                )
            }
        };

        if let Some((offset, length)) = data {
            reports.push(NtfsStreamLayoutReport {
                path: full_path,
                offset,
                length,
            });
        } else {
            folders.insert(i, full_path);
        }
    }

    Ok(reports)
}
