// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt;

use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::sensitive::zeroize_json_value;

include!("generated/payload_models_api.rs");

impl fmt::Debug for SdJwtDisclosure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SdJwtDisclosure([REDACTED])")
    }
}

impl Zeroize for SdJwtDisclosure {
    fn zeroize(&mut self) {
        self.salt_b64u.zeroize();
        self.key.zeroize();
        zeroize_json_value(&mut self.value);
    }
}

impl Drop for SdJwtDisclosure {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SdJwtDisclosure {}
