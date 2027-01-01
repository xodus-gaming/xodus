//! Cryptographic utilities for decrypting MSIXVC packages.
//!
//! MSIXVC packages use XTS-AES to protect the game's files. To decrypt a
//! package, create a new [`Xts128Dec`] cipher by providing the Content
//! Integrity Key (CIK) of the package to [`Xts128Dec::new`].
//!
//! Each XVC region is encrypted independently (or not encrypted at all) as
//! stated in the XVC Info header, so create a new [`TweakGenerator`] for each
//! XVC region to decrypt. Each page of the region is encrypted with its own
//! `data_unit`, which can be obtained from the hash tree. Finally, get the
//! [`Tweak`] for the page via [`TweakGenerator::with_data_unit`] and decrypt
//! the page using [`Xts128Dec::decrypt_page`].

use crate::layout::PAGE_SIZE;

use std::iter;

use aes::cipher::typenum::{U4, U8, U16, U32};
use aes::cipher::{Array, BlockCipherDecrypt, BlockCipherEncrypt, Key, KeyInit, KeySizeUser};
use aes::{Aes128Dec, Aes128Enc, Block};
use uuid::Uuid;

/// Generator of [`Tweak`] values for an XVC region.
///
/// Created via [`Self::new`], it stores all common fields needed to generate
/// every tweak for an XVC region. Each individual [`Tweak`] is created via
/// [`Self::with_data_unit`].
#[derive(Clone, Debug)]
pub struct TweakGenerator {
    region_id: Array<u8, U4>,
    vduid: Array<u8, U8>,
}

impl TweakGenerator {
    /// Creates a new generator for the tweaks of an XVC region.
    ///
    /// `region_id` must be the numeric ID of the XVC region. `vduid` must be
    /// the VDUID stored in the package header (same as the content ID).
    pub fn new(region_id: u32, vduid: Uuid) -> Self {
        Self {
            region_id: Array(region_id.to_le_bytes()),
            vduid: Array::<u8, U16>(vduid.to_bytes_le()).split().0,
        }
    }

    /// Creates a [`Tweak`] for the page identified by `data_unit`.
    ///
    /// `data_unit` comes from the hash tree, where it's stored alongside the
    /// hash of the corresponding page.
    pub fn with_data_unit(&self, data_unit: u32) -> Tweak {
        let buf = Array::<u8, U4>(data_unit.to_le_bytes())
            .concat(self.region_id)
            .concat(self.vduid);

        Tweak(buf)
    }
}

/// Per-page encryption tweak.
///
/// It's derived from a [`TweakGenerator`] by providing a `data_unit` via
/// [`TweakGenerator::with_data_unit`].
#[derive(Clone, Copy, Debug)]
pub struct Tweak(Array<u8, U16>);

impl Tweak {
    fn encrypt(self, tweak_cipher: &Aes128Enc) -> u128 {
        let mut block = self.0;
        tweak_cipher.encrypt_block(&mut block);
        u128::from_le_bytes(block.0)
    }
}

/// Multiplies a polynomial by `x` in the Galois field `GF(2^128)` modulo
/// `x¹²⁸ + x⁷ + x² + x + 1`, the irreducible polynomial used by XTS-AES.
#[inline]
const fn gf_mul_x(n: u128) -> u128 {
    // The mask is `0x87` if the high bit is set, or 0 otherwise.
    let mask = (n >> 127).wrapping_neg() & 0x87;
    (n << 1) ^ mask
}

/// Transforms a page using XTS-AES.
///
/// Each 16-byte block is transformed as `out = transform(in ⊕ T) ⊕ T`, where `T` is the
/// AES-encrypted tweak, advanced by one GF(2¹²⁸) multiplication per block.
///
/// The `transform` function is called with each block after the tweak is applied, and should
/// perform either AES encryption or decryption.
#[inline]
fn transform_page_xts<F>(
    page: &mut [u8; PAGE_SIZE],
    tweak: Tweak,
    tweak_cipher: &Aes128Enc,
    transform: F,
) where
    F: Fn(&mut Block),
{
    // XTS requires the data length to be a multiple of the block size (16 bytes).
    const { assert!(PAGE_SIZE.is_multiple_of(16)) };

    // Every tweak in the iterator is calculated by applying `gf_mul_x` to the previous one.
    let tweaks = iter::successors(Some(tweak.encrypt(tweak_cipher)), |t| Some(gf_mul_x(*t)));

    for (block, tweak) in page.as_chunks_mut::<16>().0.iter_mut().zip(tweaks) {
        let mut out = u128::from_le_bytes(*block);

        out ^= tweak;
        out = {
            let mut buf = Array(out.to_le_bytes());
            transform(&mut buf);
            u128::from_le_bytes(buf.0)
        };
        out ^= tweak;

        *block = out.to_le_bytes();
    }
}

/// XTS-AES-128 cipher (decrypt-only).
///
/// Can be created from a Content Integrity Key (CIK) via [`Self::new`].
#[derive(Clone, Debug)]
pub struct Xts128Dec {
    tweak_cipher: Aes128Enc,
    data_cipher: Aes128Dec,
}

impl KeySizeUser for Xts128Dec {
    type KeySize = U32;
}

impl KeyInit for Xts128Dec {
    /// Creates a decrypt-only XTS-AES-128 cipher from a Content Integrity Key.
    ///
    /// The first half of the CIK will be used as the tweak key, and the second
    /// half will be used as the data key.
    fn new(key: &Key<Self>) -> Self {
        let (tweak_key, data_key) = key.split_ref();

        Self {
            tweak_cipher: Aes128Enc::new(tweak_key),
            data_cipher: Aes128Dec::new(data_key),
        }
    }
}

impl Xts128Dec {
    /// Decrypts a page using XTS-AES.
    pub fn decrypt_page(&self, page: &mut [u8; PAGE_SIZE], tweak: Tweak) {
        transform_page_xts(page, tweak, &self.tweak_cipher, |block| {
            self.data_cipher.decrypt_block(block);
        });
    }
}
