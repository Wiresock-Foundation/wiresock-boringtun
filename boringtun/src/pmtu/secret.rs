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

use std::fmt;
use zeroize::Zeroizing;

/// The echo filler key of one adapter epoch: never formatted, wiped on drop.
///
/// The array lives on the heap inside its `Zeroizing` wrapper from the
/// moment it exists: [`FillKey::draw`] allocates the zeroed wrapper and the
/// generator writes the key straight into it, so the library never holds the
/// key in a plain array, and moving a `FillKey` moves only the pointer.
pub(crate) struct FillKey(Box<Zeroizing<[u8; 32]>>);

impl FillKey {
    /// Draw a fresh key from `fill` directly into its wiped storage. A
    /// failed or partial draw drops the buffer, which wipes whatever was
    /// written; no other library-owned copy of the bytes exists.
    pub(crate) fn draw<E>(fill: impl FnOnce(&mut [u8]) -> Result<(), E>) -> Result<Self, E> {
        let mut key = Box::new(Zeroizing::new([0u8; 32]));
        fill(&mut key[..])?;
        Ok(Self(key))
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

impl fmt::Debug for FillKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FillKey(<redacted>)")
    }
}
