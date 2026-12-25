// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use zeroize::{Zeroize, ZeroizeOnDrop};

include!("generated/verified_disclosure_models_api.rs");

include!("generated/verified_disclosure_methods_api.rs");

impl VerifiedDisclosure {
    fn claim_path_impl(&self) -> &str {
        &self.claim_path
    }

    fn value_jcs_impl(&self) -> &[u8] {
        &self.value_jcs
    }
}

impl core::fmt::Debug for VerifiedDisclosure {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("VerifiedDisclosure")
            .field("claim_path", &"<redacted>")
            .field("value_jcs", &"<redacted>")
            .finish()
    }
}
