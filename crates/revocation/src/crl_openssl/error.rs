// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;

include!("generated/error_models_api.rs");

impl From<CrlError> for IdentityCoreErrorReason {
    fn from(error: CrlError) -> Self {
        match error {
            CrlError::InvalidCrl | CrlError::TooLarge => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_INVALID_EVIDENCE
            }
            CrlError::MissingIssuer | CrlError::IssuerMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_CHAIN_INVALID
            }
            CrlError::BadSignature => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_INVALID_SIGNATURE
            }
            CrlError::InvalidTime => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_INVALID_TIME_WINDOW
            }
            CrlError::Unsupported
            | CrlError::UnsupportedScope
            | CrlError::UnsupportedCriticalExtension => {
                Self::IDENTITY_CORE_ERROR_REASON_REVOCATION_STATUS_UNSUPPORTED
            }
        }
    }
}

#[cfg(test)]
#[path = "error_proto_error_tests.rs"]
mod proto_error_tests;
