// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use identity_presentation_delivery_core::{DeliveryEnvelope, DeliveryError, DeliveryPayload};

include!("generated/limits_models_api.rs");

impl Default for WebLimits {
    fn default() -> Self {
        Self {
            // Conservative: most QR scanners tolerate more, but keep safe by default.
            max_qr_bytes: 2048,
            max_url_bytes: 4096,
        }
    }
}

include!("generated/limits_operations_api.rs");

fn enforce_limits_impl(
    env: &DeliveryEnvelope,
    now_unix: u64,
    limits: &WebLimits,
) -> Result<(), DeliveryError> {
    if let Some(exp) = env.expires_at {
        if now_unix > exp {
            return Err(DeliveryError::Expired);
        }
    }

    let size = match &env.payload {
        DeliveryPayload::Bytes(b) => b.len(),
        DeliveryPayload::Text(s) => s.len(),
    };

    if size > limits.max_qr_bytes {
        return Err(DeliveryError::PayloadTooLarge);
    }

    Ok(())
}
