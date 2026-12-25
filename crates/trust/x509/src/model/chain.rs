// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use zeroize::{Zeroize, ZeroizeOnDrop};

use super::X509Certificate;

include!("generated/chain_models_api.rs");

impl core::fmt::Debug for X509Chain {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("X509Chain")
            .field("certs", &"<redacted>")
            .finish()
    }
}

include!("generated/chain_methods_api.rs");

include!("generated/chain_providers_api.rs");

impl X509Chain {
    fn leaf_impl(&self) -> Option<&X509Certificate> {
        self.certs.first()
    }

    fn intermediates_impl(&self) -> impl Iterator<Item = &X509Certificate> {
        let intermediate_count = self.certs.len().saturating_sub(2);
        self.certs.iter().skip(1).take(intermediate_count)
    }

    fn trust_anchor_impl(&self) -> Option<&X509Certificate> {
        self.certs.last()
    }
}
