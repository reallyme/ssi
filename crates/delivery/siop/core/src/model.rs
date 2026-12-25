// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use zeroize::{Zeroize, ZeroizeOnDrop};

#[path = "model_json.rs"]
mod json;

include!("generated/model_api.rs");

include!("generated/model_result_api.rs");

include!("generated/model_models_api.rs");

// Requests, responses, and verified claims contain stable identifiers, bearer
// tokens, and replay-binding material. A uniform policy prevents newly added
// fields from becoming visible through diagnostics by default.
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

impl_redacted_debug!(
    SiopAuthenticationRequest,
    SiopAuthenticationResponse,
    SiopIdTokenClaims,
    SiopSubjectJwk,
);
