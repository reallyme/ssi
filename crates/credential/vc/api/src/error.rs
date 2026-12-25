// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

use identity_credential_claims_core::ClaimsError;
use reallyme_credential::committed::error::VcError;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

include!("generated/error_domain_api.rs");

impl From<ClaimsError> for VcApiError {
    fn from(e: ClaimsError) -> Self {
        VcApiError::ClaimsRegistry(e)
    }
}

include!("generated/error_models_api.rs");

impl From<ClaimValueErrorReason> for IdentityCoreErrorReason {
    fn from(reason: ClaimValueErrorReason) -> Self {
        match reason {
            ClaimValueErrorReason::Unspecified => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_CLAIM_VALUE_UNSPECIFIED
            }
            ClaimValueErrorReason::ExpectedString => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_CLAIM_VALUE_EXPECTED_STRING
            }
            ClaimValueErrorReason::ExpectedBoolean => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_CLAIM_VALUE_EXPECTED_BOOLEAN
            }
            ClaimValueErrorReason::ExpectedInteger => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_CLAIM_VALUE_EXPECTED_INTEGER
            }
            ClaimValueErrorReason::ExpectedSignedInteger => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_CLAIM_VALUE_EXPECTED_SIGNED_INTEGER
            }
            ClaimValueErrorReason::ExpectedUnsignedInteger => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_CLAIM_VALUE_EXPECTED_UNSIGNED_INTEGER
            }
            ClaimValueErrorReason::ExpectedNumber => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_CLAIM_VALUE_EXPECTED_NUMBER
            }
            ClaimValueErrorReason::ExpectedDecimal => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_CLAIM_VALUE_EXPECTED_DECIMAL
            }
            ClaimValueErrorReason::ExpectedBytes => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_CLAIM_VALUE_EXPECTED_BYTES
            }
            ClaimValueErrorReason::ExpectedDate => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_CLAIM_VALUE_EXPECTED_DATE
            }
            ClaimValueErrorReason::ExpectedNull => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_CLAIM_VALUE_EXPECTED_NULL
            }
            ClaimValueErrorReason::ExpectedObject => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_CLAIM_VALUE_EXPECTED_OBJECT
            }
            ClaimValueErrorReason::ExpectedArray => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_CLAIM_VALUE_EXPECTED_ARRAY
            }
        }
    }
}

impl From<VcApiError> for IdentityCoreErrorReason {
    fn from(reason: VcApiError) -> Self {
        match reason {
            VcApiError::Upstream(failure) => failure.context(),
            VcApiError::UnsupportedProfile => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_API_UNSUPPORTED_PROFILE
            }
            VcApiError::InvalidIssuer => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_API_INVALID_ISSUER
            }
            VcApiError::InvalidSubject => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_API_INVALID_SUBJECT
            }
            VcApiError::InvalidValidity => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_API_INVALID_VALIDITY
            }
            VcApiError::InvalidStatus => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_API_INVALID_STATUS
            }
            VcApiError::ClaimsRegistry(error) => error.into(),
            VcApiError::InvalidClaimValue(reason) => reason.into(),
            VcApiError::MissingRequiredClaim => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_API_MISSING_REQUIRED_CLAIM
            }
            VcApiError::QeaaRequired => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_API_QEAA_REQUIRED
            }
            VcApiError::QeaaInvalid => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_API_QEAA_INVALID
            }
            VcApiError::IssuanceFailed => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_API_ISSUANCE_FAILED
            }
            VcApiError::VcCore(error) => error.into(),
            VcApiError::EncoderNotAvailable => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_API_ENCODER_NOT_AVAILABLE
            }
            VcApiError::EncodingFailed => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_API_ENCODING_FAILED
            }
            VcApiError::ProtoCodec => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_API_PROTO_CODEC
            }
            VcApiError::Compression => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_API_COMPRESSION
            }
        }
    }
}

#[cfg(test)]
#[path = "error_proto_error_tests.rs"]
mod proto_error_tests;

impl reallyme_ssi_proto::upstream_failure::StackErrorSource for VcApiError {
    fn upstream_failure(&self) -> Option<reallyme_ssi_proto::upstream_failure::UpstreamFailure> {
        match self {
            Self::Upstream(failure) => Some(*failure),
            Self::ClaimsRegistry(source) => {
                reallyme_ssi_proto::upstream_failure::StackErrorSource::upstream_failure(source)
            }
            Self::VcCore(source) => {
                reallyme_ssi_proto::upstream_failure::StackErrorSource::upstream_failure(source)
            }
            Self::UnsupportedProfile
            | Self::InvalidIssuer
            | Self::InvalidSubject
            | Self::InvalidValidity
            | Self::InvalidStatus
            | Self::InvalidClaimValue(..)
            | Self::MissingRequiredClaim
            | Self::QeaaRequired
            | Self::QeaaInvalid
            | Self::IssuanceFailed
            | Self::EncoderNotAvailable
            | Self::EncodingFailed
            | Self::ProtoCodec
            | Self::Compression => None,
        }
    }
}

include!("generated/error_methods_api.rs");

impl VcApiError {
    fn from_component_impl(
        source: impl reallyme_ssi_proto::upstream_failure::StackErrorSource,
        context: Self,
    ) -> Self {
        match source.upstream_failure() {
            Some(failure) => Self::Upstream(failure.with_context(reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason::from(context))),
            None => context,
        }
    }
}

impl From<VcApiError>
    for reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError
{
    fn from(error: VcApiError) -> Self {
        if let Some(failure) =
            reallyme_ssi_proto::upstream_failure::StackErrorSource::upstream_failure(&error)
        {
            return failure.into();
        }
        reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason::from(error).into()
    }
}
