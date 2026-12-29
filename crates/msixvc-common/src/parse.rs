//! Additional types for parsing with a [`BytesReader`].
//!
//! The implementations of [`BinaryParse`] for these types are not intended for
//! general use, as they provide only one of the many ways to parse each type,
//! the one used in `MSIXVC` binaries (for example, a UUID can be parsed in
//! little-endian vs big-endian).

use std::cmp::{Ord, Ordering, PartialOrd};
use std::convert::Infallible;
use std::fmt::{self, Debug, Display};
use std::marker::PhantomData;
use std::ops::Mul;

use jiff::{SignedDuration, Timestamp};
use parse_exact::byteorder::little_endian::*;
use parse_exact::generic_array::ArrayLength;
use parse_exact::typenum::{self, Prod};
use parse_exact::{BinaryParse, BytesReader, EmptyReader};
use uuid::Uuid;

/// A version number that consists of major, minor, patch, and build components.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Version {
    pub major: u16,
    pub minor: u16,
    pub patch: u16,
    pub build: u16,
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then(self.minor.cmp(&other.minor))
            .then(self.patch.cmp(&other.patch))
            .then(self.build.cmp(&other.build))
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}.{}.{}.{}",
            self.major, self.minor, self.patch, self.build
        )
    }
}

impl Debug for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Use the Display implementation as the Debug one
        write!(f, "{}", self)
    }
}

impl BinaryParse for Version {
    type Size = typenum::U8;
    type Output = Version;
    type Error = Infallible;

    #[inline]
    fn parse<'a>(
        r: BytesReader<'a, Self::Size>,
    ) -> Result<(Self::Output, EmptyReader<'a>), Self::Error> {
        let (build, r) = r.read::<U16>();
        let (patch, r) = r.read::<U16>();
        let (minor, r) = r.read::<U16>();
        let (major, r) = r.read::<U16>();

        Ok((
            Version {
                build,
                patch,
                minor,
                major,
            },
            r,
        ))
    }
}

/// A marker type that implements [`BinaryParse`] for parsing a mixed-endian
/// GUID.
pub struct UuidLe;

impl BinaryParse for UuidLe {
    type Size = typenum::U16;
    type Output = Uuid;
    type Error = Infallible;

    #[inline]
    fn parse<'a>(
        r: BytesReader<'a, Self::Size>,
    ) -> Result<(Self::Output, EmptyReader<'a>), Self::Error> {
        let (&uuid, r) = r.remaining();
        Ok((Uuid::from_bytes_le(uuid.into_array()), r))
    }
}

/// Converts a Microsoft FILETIME into a [`jiff::Timestamp`].
#[inline]
fn microsoft_filetime(filetime: i64) -> Timestamp {
    // FILETIME counts 100ns intervals since 1601-01-01T00:00:00Z.
    const FILETIME_EPOCH: Timestamp = Timestamp::constant(-11_644_473_600, 0);

    let duration = SignedDuration::try_from_nanos_i128(filetime as i128 * 100)
        .expect("the i64 number of 100ns intervals always fits into a valid SignedDuration");

    FILETIME_EPOCH.checked_add(duration).unwrap_or_else(|_| {
        if duration.is_negative() {
            Timestamp::MIN
        } else {
            Timestamp::MAX
        }
    })
}

/// A marker type that implements [`BinaryParse`] for parsing a Microsoft FILETIME
/// into a [`jiff`]'s [`Timestamp`].
pub struct Filetime;

impl BinaryParse for Filetime {
    type Size = typenum::U8;
    type Output = Timestamp;
    type Error = Infallible;

    #[inline]
    fn parse<'a>(
        r: BytesReader<'a, Self::Size>,
    ) -> Result<(Self::Output, EmptyReader<'a>), Self::Error> {
        let (filetime, r) = r.read::<I64>();
        Ok((microsoft_filetime(filetime), r))
    }
}

fn parse_utf16le_lossy(data: &[u8]) -> String {
    // Find the first null character
    let end = data
        .as_chunks::<2>()
        .0
        .iter()
        .position(|c| *c == [0, 0])
        .map_or(data.len(), |i| i * 2);

    String::from_utf16le_lossy(&data[..end])
}

/// A marker type that implements [`BinaryParse`] for parsing a little-endian
/// UTF-16 string from an array of `Units` code units (2 bytes each).
///
/// Invalid data will be replaced with the replacement character, and the
/// string will get truncated at the first null character.
pub struct Utf16LeLossy<Units: ArrayLength> {
    _phantom: PhantomData<Units>,
}

impl<Units> BinaryParse for Utf16LeLossy<Units>
where
    Units: ArrayLength,
    Units: Mul<typenum::U2, Output: ArrayLength>,
{
    type Size = Prod<Units, typenum::U2>;
    type Output = String;
    type Error = Infallible;

    #[inline]
    fn parse<'a>(
        r: BytesReader<'a, Self::Size>,
    ) -> Result<(Self::Output, EmptyReader<'a>), Self::Error> {
        let (bytes, r) = r.remaining();
        Ok((parse_utf16le_lossy(bytes), r))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_version_cmp() {
        let lower = Version {
            major: 1,
            minor: 26,
            patch: 3005,
            build: 0,
        };
        let higher = Version {
            major: 1,
            minor: 26,
            patch: 3101,
            build: 0,
        };
        let other_high = Version {
            major: 1,
            minor: 26,
            patch: 3101,
            build: 0,
        };
        let other_high2 = Version {
            major: 2,
            minor: 26,
            patch: 3101,
            build: 0,
        };

        assert!(lower < higher);
        assert!(higher > lower);
        assert!(higher == other_high);
        assert!(other_high2 > other_high);
    }
}
