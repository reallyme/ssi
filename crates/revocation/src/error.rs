// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;

include!("generated/error_domain_api.rs");

include!("generated/error_models_api.rs");

impl From<RevocationCacheError> for IdentityCoreErrorReason {
    fn from(error: RevocationCacheError) -> Self {
        match error {
            RevocationCacheError::MissingExpiry | RevocationCacheError::InvalidExpiry => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_INVALID_TIME_WINDOW
            }
            RevocationCacheError::CapacityExceeded | RevocationCacheError::InvalidCapacity => {
                Self::IDENTITY_CORE_ERROR_REASON_RESOURCE_LIMIT_EXCEEDED
            }
        }
    }
}

impl From<StatusCheckError> for IdentityCoreErrorReason {
    fn from(error: StatusCheckError) -> Self {
        match error {
            StatusCheckError::Revoked => Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_REVOKED,
            StatusCheckError::Suspended => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_SUSPENDED
            }
            StatusCheckError::Expired => Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_EXPIRED,
            StatusCheckError::NotYetValid => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_NOT_YET_VALID
            }
            StatusCheckError::InvalidIndex => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_INVALID_INDEX
            }
            StatusCheckError::InvalidList => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_INVALID_EVIDENCE
            }
            StatusCheckError::InvalidSignature => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_INVALID_SIGNATURE
            }
            StatusCheckError::Unavailable => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_UNAVAILABLE
            }
            StatusCheckError::Unknown => Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_UNKNOWN,
            StatusCheckError::Unsupported => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_UNSUPPORTED
            }
        }
    }
}

impl From<RevocationPolicyError> for IdentityCoreErrorReason {
    fn from(error: RevocationPolicyError) -> Self {
        match error {
            RevocationPolicyError::InvalidEvaluationTime => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_INVALID_TIME_WINDOW
            }
            RevocationPolicyError::NoSources => {
                Self::IDENTITY_CORE_ERROR_REASON_REVOCATION_SOURCE_NOT_CONFIGURED
            }
            RevocationPolicyError::Unavailable => {
                Self::IDENTITY_CORE_ERROR_REASON_REVOCATION_SOURCES_UNAVAILABLE
            }
        }
    }
}

impl From<RevocationRecordError> for IdentityCoreErrorReason {
    fn from(error: RevocationRecordError) -> Self {
        match error {
            RevocationRecordError::InvalidRecord => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_INVALID_EVIDENCE
            }
            RevocationRecordError::InvalidLabel | RevocationRecordError::MissingOcspPolicy => {
                Self::IDENTITY_CORE_ERROR_REASON_INVALID_INPUT
            }
        }
    }
}

#[cfg(test)]
mod record_tests {
    use super::*;

    #[test]
    fn record_failures_keep_their_boundary_reason() {
        assert_eq!(
            IdentityCoreErrorReason::from(RevocationRecordError::InvalidRecord),
            IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_INVALID_EVIDENCE
        );
        assert_eq!(
            IdentityCoreErrorReason::from(RevocationRecordError::InvalidLabel),
            IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_INVALID_INPUT
        );
        assert_eq!(
            IdentityCoreErrorReason::from(RevocationRecordError::MissingOcspPolicy),
            IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_INVALID_INPUT
        );
    }
}
