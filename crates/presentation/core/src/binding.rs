// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop};

include!("generated/binding_api.rs");

impl fmt::Debug for PresentationBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PresentationBinding(<redacted>)")
    }
}

impl Zeroize for PresentationBinding {
    fn zeroize(&mut self) {
        self.nonce.zeroize();
        self.audience_hash.zeroize();
        self.expiry_unix.zeroize();
    }
}

impl Drop for PresentationBinding {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for PresentationBinding {}
