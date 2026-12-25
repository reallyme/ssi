// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;
use zeroize::{Zeroize, ZeroizeOnDrop};

include!("generated/model_symbols_api.rs");

include!("generated/model_models_api.rs");

/// Shared schema-defined disclosure mode.
pub use reallyme_ssi_proto::generated::proto::identity::credential::v1::DisclosureMode;

include!("generated/model_domain_api.rs");

impl Zeroize for ClaimsRegistry {
    fn zeroize(&mut self) {
        self.claimset_id.zeroize();

        // BTreeMap keys cannot be reached mutably. Taking ownership ensures
        // both canonical paths and their definitions are wiped before the
        // backing allocations are released.
        let claims = core::mem::take(&mut self.claims);
        for (mut path, mut definition) in claims {
            path.zeroize();
            definition.zeroize();
        }
    }
}

impl Drop for ClaimsRegistry {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for ClaimsRegistry {}

// Registry identifiers and paths can disclose the shape of identity data.
// Uniform redaction prevents future fields from silently widening diagnostics.
macro_rules! impl_redacted_debug {
    ($($type_name:ty),+ $(,)?) => {
        $(
            impl core::fmt::Debug for $type_name {
                fn fmt(
                    &self,
                    formatter: &mut core::fmt::Formatter<'_>,
                ) -> core::fmt::Result {
                    formatter
                        .debug_struct(stringify!($type_name))
                        .field("contents", &"<redacted>")
                        .finish()
                }
            }
        )+
    };
}

impl_redacted_debug!(ClaimDisclosurePolicy, ClaimDefinition, ClaimsRegistry);
