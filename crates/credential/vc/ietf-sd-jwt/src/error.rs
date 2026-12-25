// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

include!("generated/error_models_api.rs");

impl From<IetfSdJwtVcError> for IdentityCoreErrorReason {
    fn from(reason: IetfSdJwtVcError) -> Self {
        match reason {
            IetfSdJwtVcError::Upstream(failure) => failure.context(),
            IetfSdJwtVcError::InvalidInput => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_IETF_SD_JWT_VC_INVALID_INPUT
            }
            IetfSdJwtVcError::MissingAlgorithm => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_IETF_SD_JWT_VC_MISSING_ALGORITHM
            }
            IetfSdJwtVcError::UnsupportedAlgorithm
            | IetfSdJwtVcError::UnsupportedHashAlgorithm => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_IETF_SD_JWT_VC_UNSUPPORTED_ALGORITHM
            }
            IetfSdJwtVcError::Signature => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_IETF_SD_JWT_VC_SIGNATURE
            }
            IetfSdJwtVcError::Verification => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_IETF_SD_JWT_VC_VERIFICATION
            }
            IetfSdJwtVcError::MissingKeyBinding => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_SD_JWT_HOLDER_BINDING_FAILED
            }
            IetfSdJwtVcError::Serialization => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_IETF_SD_JWT_VC_SERIALIZATION
            }
            IetfSdJwtVcError::InvalidCompactFormat => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_IETF_SD_JWT_VC_INVALID_COMPACT_FORMAT
            }
            IetfSdJwtVcError::InvalidDisclosure => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_IETF_SD_JWT_VC_INVALID_DISCLOSURE
            }
            IetfSdJwtVcError::DisclosureDigestMismatch => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_IETF_SD_JWT_VC_DISCLOSURE_DIGEST_MISMATCH
            }
            IetfSdJwtVcError::DuplicateClaimKey => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_IETF_SD_JWT_VC_DUPLICATE_CLAIM_KEY
            }
            IetfSdJwtVcError::ReservedClaimKey => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_IETF_SD_JWT_VC_RESERVED_CLAIM_KEY
            }
            IetfSdJwtVcError::InvalidJwtHeader => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_IETF_SD_JWT_VC_INVALID_JWT_HEADER
            }
            IetfSdJwtVcError::MissingSdClaim => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_IETF_SD_JWT_VC_MISSING_SD_CLAIM
            }
            IetfSdJwtVcError::InvalidSdClaim => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_IETF_SD_JWT_VC_INVALID_SD_CLAIM
            }
            IetfSdJwtVcError::InvalidVerificationPolicy
            | IetfSdJwtVcError::ProcessingLimitExceeded
            | IetfSdJwtVcError::DisclosurePathNotFound => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_IETF_SD_JWT_VC_INVALID_INPUT
            }
            IetfSdJwtVcError::InvalidTemporalClaim
            | IetfSdJwtVcError::CredentialExpired
            | IetfSdJwtVcError::CredentialNotYetValid => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_INVALID_VALIDITY_WINDOW
            }
        }
    }
}

#[cfg(test)]
#[path = "error_proto_error_tests.rs"]
mod proto_error_tests;

impl reallyme_ssi_proto::upstream_failure::StackErrorSource for IetfSdJwtVcError {
    fn upstream_failure(&self) -> Option<reallyme_ssi_proto::upstream_failure::UpstreamFailure> {
        match self {
            Self::Upstream(failure) => Some(*failure),
            Self::InvalidInput
            | Self::MissingAlgorithm
            | Self::UnsupportedAlgorithm
            | Self::UnsupportedHashAlgorithm
            | Self::Signature
            | Self::Verification
            | Self::MissingKeyBinding
            | Self::Serialization
            | Self::InvalidCompactFormat
            | Self::InvalidDisclosure
            | Self::DisclosureDigestMismatch
            | Self::DuplicateClaimKey
            | Self::ReservedClaimKey
            | Self::InvalidJwtHeader
            | Self::MissingSdClaim
            | Self::InvalidSdClaim
            | Self::InvalidVerificationPolicy
            | Self::InvalidTemporalClaim
            | Self::CredentialExpired
            | Self::CredentialNotYetValid
            | Self::ProcessingLimitExceeded
            | Self::DisclosurePathNotFound => None,
        }
    }
}

include!("generated/error_methods_api.rs");

impl IetfSdJwtVcError {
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

impl From<IetfSdJwtVcError>
    for reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError
{
    fn from(error: IetfSdJwtVcError) -> Self {
        if let Some(failure) =
            reallyme_ssi_proto::upstream_failure::StackErrorSource::upstream_failure(&error)
        {
            return failure.into();
        }
        reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason::from(error).into()
    }
}
