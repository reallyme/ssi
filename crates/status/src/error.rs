// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;

include!("generated/error_models_api.rs");

impl From<CredentialStatusInvalidReason> for IdentityCoreErrorReason {
    fn from(reason: CredentialStatusInvalidReason) -> Self {
        match reason {
            CredentialStatusInvalidReason::EmptyIssuer => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_EMPTY_ISSUER
            }
            CredentialStatusInvalidReason::InvalidLength => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_INVALID_LENGTH
            }
            CredentialStatusInvalidReason::TooLarge => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_TOO_LARGE
            }
            CredentialStatusInvalidReason::InvalidEncodedList => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_INVALID_ENCODED_LIST
            }
            CredentialStatusInvalidReason::InvalidTimeWindow => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_INVALID_TIME_WINDOW
            }
            CredentialStatusInvalidReason::UnsupportedPurpose => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_UNSUPPORTED_PURPOSE
            }
            CredentialStatusInvalidReason::InvalidIndex => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_INVALID_INDEX
            }
            CredentialStatusInvalidReason::InvalidSignatureMetadata => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_INVALID_SIGNATURE_METADATA
            }
            CredentialStatusInvalidReason::PayloadEncoding => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_PAYLOAD_ENCODING
            }
        }
    }
}

impl From<CredentialStatusError> for IdentityCoreErrorReason {
    fn from(error: CredentialStatusError) -> Self {
        match error {
            CredentialStatusError::InvalidInput(reason) => reason.into(),
            CredentialStatusError::InvalidSignature => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_INVALID_SIGNATURE
            }
            CredentialStatusError::Revoked => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_REVOKED
            }
            CredentialStatusError::Suspended => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_SUSPENDED
            }
            CredentialStatusError::Expired => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_EXPIRED
            }
            CredentialStatusError::NotYetValid => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_NOT_YET_VALID
            }
        }
    }
}

#[cfg(test)]
#[path = "error_proto_error_tests.rs"]
mod proto_error_tests;
