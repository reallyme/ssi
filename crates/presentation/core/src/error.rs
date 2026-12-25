// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;

include!("generated/error_models_api.rs");

impl From<VpError> for IdentityCoreErrorReason {
    fn from(error: VpError) -> Self {
        match error {
            VpError::InvalidPresentation => {
                Self::IDENTITY_CORE_ERROR_REASON_PRESENTATION_INVALID_RESPONSE
            }
            VpError::UnsupportedPresentation => Self::IDENTITY_CORE_ERROR_REASON_UNSUPPORTED_FORMAT,
            VpError::Crypto => Self::IDENTITY_CORE_ERROR_REASON_INVALID_SIGNATURE,
            VpError::InvalidDisclosure => {
                Self::IDENTITY_CORE_ERROR_REASON_PRESENTATION_POLICY_NOT_SATISFIED
            }
        }
    }
}
