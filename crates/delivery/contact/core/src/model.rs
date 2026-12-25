// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use zeroize::{Zeroize, ZeroizeOnDrop};

include!("generated/model_models_api.rs");

include!("generated/model_result_api.rs");

include!("generated/model_domain_api.rs");

impl core::fmt::Debug for ContactMessage {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("ContactMessage")
            .field("contents", &"<redacted>")
            .finish()
    }
}

impl core::fmt::Debug for ContactFrame {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("ContactFrame")
            .field("contents", &"<redacted>")
            .finish()
    }
}
