// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;

include!("generated/error_models_api.rs");

impl From<OcspError> for IdentityCoreErrorReason {
    fn from(error: OcspError) -> Self {
        match error {
            OcspError::Revoked => Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_REVOKED,
            OcspError::Unknown => Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_CHECK_FAILED,
            OcspError::Expired => Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_EXPIRED,
            OcspError::InvalidResponse => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_INVALID_EVIDENCE
            }
            OcspError::UntrustedResponder => Self::IDENTITY_CORE_ERROR_REASON_TRUST_STATUS_FAILURE,
            OcspError::Unavailable => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_UNAVAILABLE
            }
            OcspError::Unsupported => Self::IDENTITY_CORE_ERROR_REASON_UNSUPPORTED_ALGORITHM,
        }
    }
}

#[cfg(test)]
#[path = "error_proto_error_tests.rs"]
mod proto_error_tests;
