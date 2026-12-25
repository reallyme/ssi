// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use zeroize::{Zeroize, ZeroizeOnDrop};

include!("generated/model_result_api.rs");

impl core::fmt::Debug for DeliveryPayload {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("DeliveryPayload")
            .field("contents", &"<redacted>")
            .finish()
    }
}

impl core::fmt::Debug for DeliveryEnvelope {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("DeliveryEnvelope")
            .field("contents", &"<redacted>")
            .finish()
    }
}
