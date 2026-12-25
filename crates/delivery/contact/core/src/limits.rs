// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::ContactDeliveryError;

include!("generated/limits_symbols_api.rs");

include!("generated/limits_models_api.rs");

impl Default for ContactLimits {
    fn default() -> Self {
        Self {
            // 64 KiB is a reasonable ceiling for contact payloads; higher-level
            // signed payloads (mdoc/OpenID4VP) should stay well below this.
            max_message_bytes: MAX_CONTACT_MESSAGE_CBOR_BYTES,

            // Typical BLE ATT payloads are much smaller, but this is the CBOR
            // envelope size. Apps can set lower values for real transports.
            max_frame_bytes: 1_024,

            // 64 KiB / 512B ~ 128 frames; allow some headroom.
            max_frames: 256,

            // 128-bit session IDs.
            session_id_len: CONTACT_SESSION_ID_BYTES,
        }
    }
}

include!("generated/limits_methods_api.rs");

impl ContactLimits {
    fn validate_impl(&self) -> Result<(), ContactDeliveryError> {
        if self.max_message_bytes == 0
            || self.max_message_bytes > MAX_CONTACT_MESSAGE_CBOR_BYTES
            || self.max_frame_bytes == 0
            || self.max_frame_bytes > MAX_CONTACT_FRAME_CBOR_BYTES
            || self.max_frames == 0
            || self.max_frames > MAX_CONTACT_FRAMES
            || self.session_id_len != CONTACT_SESSION_ID_BYTES
        {
            return Err(ContactDeliveryError::InvalidInput);
        }

        Ok(())
    }
}
