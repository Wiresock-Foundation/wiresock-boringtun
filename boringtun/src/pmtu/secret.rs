// Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Library-owned secret bytes of the secondary adapters (D-ZERO-a).
//!
//! A [`FillKey`] is the 32-byte per-epoch echo filler key `K_fill`
//! (contract section 7.2). It lives in a `zeroize::Zeroizing` array, so the
//! library's own copy is overwritten when the key is dropped, and its
//! `Debug` never formats the bytes. The wiping claim covers this array only:
//! a cryptographic library that derives its own state from the key (the
//! HMAC key schedule in `ring`) keeps copies this type does not control.
//!
//! The responder's credential secret and the two keys derived from it (stage
//! 7.R, contract section 8.7) are held in the same wrapper, as [`SecretKey`].

use std::fmt;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// The echo filler key of one adapter epoch: never formatted, wiped on drop.
///
/// The array lives on the heap inside its `Zeroizing` wrapper from the
/// moment it exists: [`FillKey::draw`] allocates the zeroed wrapper and the
/// generator writes the key straight into it, so the library never holds the
/// key in a plain array, and moving a `FillKey` moves only the pointer.
pub(crate) struct FillKey(Box<Zeroizing<[u8; 32]>>);

/// Any other 32-byte library-owned secret: the same wiped, redacted storage.
pub(crate) type SecretKey = FillKey;

impl FillKey {
    /// Draw a fresh key from `fill` directly into its wiped storage. A
    /// failed or partial draw drops the buffer, which wipes whatever was
    /// written; no other library-owned copy of the bytes exists.
    pub(crate) fn draw<E>(fill: impl FnOnce(&mut [u8]) -> Result<(), E>) -> Result<Self, E> {
        let mut key = Box::new(Zeroizing::new([0u8; 32]));
        fill(&mut key[..])?;
        Ok(Self(key))
    }

    /// A secret from exactly 64 hexadecimal digits, decoded straight into its
    /// wiped storage. `None` for any other text, and for an all-zero secret,
    /// which is never a credential.
    #[cfg_attr(not(all(feature = "device", target_os = "linux")), allow(dead_code))]
    pub(crate) fn from_hex(text: &str) -> Option<Self> {
        let digits = text.as_bytes();
        if digits.len() != 64 {
            return None;
        }
        let nibble = |d: u8| (d as char).to_digit(16).map(|v| v as u8).ok_or(());
        let key = Self::draw(|k| {
            for (byte, pair) in k.iter_mut().zip(digits.chunks_exact(2)) {
                *byte = nibble(pair[0])? << 4 | nibble(pair[1])?;
            }
            Ok::<(), ()>(())
        })
        .ok()?;
        (!key.is_zero()).then_some(key)
    }

    #[cfg_attr(not(all(feature = "device", target_os = "linux")), allow(dead_code))]
    fn is_zero(&self) -> bool {
        self.bytes()[..].ct_eq(&[0u8; 32]).into()
    }

    /// A key with fixed bytes, for the sealed vectors only.
    #[cfg(test)]
    pub(crate) fn from_bytes(bytes: [u8; 32]) -> Self {
        Self::draw(|k| {
            k.copy_from_slice(&bytes);
            Ok::<(), ()>(())
        })
        .unwrap()
    }

    pub(crate) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The retained zeroizing array, for the type-level tests only.
    #[cfg(test)]
    pub(crate) fn inner(&self) -> &Zeroizing<[u8; 32]> {
        &self.0
    }
}

/// Constant time over the bytes.
impl PartialEq for FillKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes()[..].ct_eq(&other.bytes()[..]).into()
    }
}

impl Eq for FillKey {}

impl fmt::Debug for FillKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FillKey(<redacted>)")
    }
}
