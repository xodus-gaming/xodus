pub mod models;

use models::XvdHeader;
use msixvc_common::parse::BinaryTryParse;

use std::borrow::Borrow;

use rsa::PublicKey;
use rsa::pkcs8::{EncodePublicKey, LineEnding};
use rsa::sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt};

const SIGNATURE_SIZE: usize = 512;
const HEADER_SIZE: usize = 3584;
const HEADER_SIZE_TOTAL: usize = SIGNATURE_SIZE + HEADER_SIZE;

fn header_full_as_signature(header_full: &[u8; HEADER_SIZE_TOTAL]) -> &[u8; SIGNATURE_SIZE] {
    header_full[..SIGNATURE_SIZE].try_into().unwrap()
}

fn header_full_as_header(header_full: &[u8; HEADER_SIZE_TOTAL]) -> &[u8; HEADER_SIZE] {
    header_full[SIGNATURE_SIZE..].try_into().unwrap()
}

#[derive(Debug, Clone, Copy)]
pub struct RawMsixvcHeader<'a>(&'a [u8; HEADER_SIZE]);

impl RawMsixvcHeader<'_> {
    pub fn parse(&self) -> Result<XvdHeader, models::XvdHeaderParseError> {
        XvdHeader::try_from_slice(self.0)
    }
}

/// A struct that only lets access to the raw header after it has been verified.
///
/// To try a public key, use [`Self::unlock`].
///
/// To try multiple public keys, use [`Self::unlock_any`].
///
/// To obtain the raw header without checking its integrity, use
/// [`Self::unverified`].
#[derive(Debug)]
pub struct HeaderVerifier {
    header_full: Box<[u8; HEADER_SIZE_TOTAL]>,

    // Precomputed hash to avoid computing it in each call to `unlock`.
    hash: [u8; 32],
}

impl HeaderVerifier {
    fn new(header_full: Box<[u8; HEADER_SIZE_TOTAL]>) -> Self {
        HeaderVerifier {
            hash: Sha256::digest(header_full_as_header(&header_full)).0,
            header_full,
        }
    }

    /// Check whether the provided key verifies the header.
    fn check(&self, key: &PublicKey) -> bool {
        key.pss_verify_prehash::<Sha256>(&self.hash, header_full_as_signature(&self.header_full))
            .is_ok()
    }

    /// Returns the underlying value without checking its integrity.
    pub fn unverified(&self) -> RawMsixvcHeader<'_> {
        RawMsixvcHeader(header_full_as_header(&self.header_full))
    }

    /// Try to unlock the verifier with the provided public key.
    pub fn unlock<'a>(&'a self, key: &PublicKey) -> Option<RawMsixvcHeader<'a>> {
        if self.check(key) {
            tracing::trace!(
                public_key = key.to_public_key_pem(LineEnding::LF).unwrap_or_default(),
                "successful MSIXVC header verification"
            );
            Some(self.unverified())
        } else {
            None
        }
    }

    /// Try to unlock the verifier with any of the provided public keys, in
    /// order.
    pub fn unlock_any<I>(&self, keys: I) -> Option<RawMsixvcHeader<'_>>
    where
        I: IntoIterator,
        I::Item: Borrow<PublicKey>,
    {
        for key in keys {
            if let Some(header) = self.unlock(key.borrow()) {
                return Some(header);
            }
        }

        tracing::warn!("all RSA keys failed MSIXVC header verification");

        None
    }
}

pub async fn read_header<R: AsyncRead + Unpin>(mut reader: R) -> std::io::Result<HeaderVerifier> {
    let mut buf = Box::new([0u8; HEADER_SIZE_TOTAL]);
    reader.read_exact(&mut *buf).await?;

    // Wrap the header into a verifier struct that only returns its contents
    // when the header bytes have been verified by the appropriate RSA signature.
    Ok(HeaderVerifier::new(buf))
}
