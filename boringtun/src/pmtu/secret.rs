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
pub(crate) struct FillKey(Zeroizing<[u8; 32]>);

impl FillKey {
    pub(crate) fn new(bytes: [u8; 32]) -> Self {
        // The argument is a copy the caller owns; the library's retained
        // copy is the zeroizing one.
        Self(Zeroizing::new(bytes))
    }

    pub(crate) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The retained zeroizing array, for the type-level test only.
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
