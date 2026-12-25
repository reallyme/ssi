// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;

include!("generated/error_models_api.rs");

impl From<ClaimsInvalidReason> for IdentityCoreErrorReason {
    fn from(reason: ClaimsInvalidReason) -> Self {
        match reason {
            ClaimsInvalidReason::EmptyClaimsetId => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_EMPTY_CLAIMSET_ID
            }
            ClaimsInvalidReason::EmptyClaimId => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_EMPTY_CLAIM_ID
            }
            ClaimsInvalidReason::ClaimKeyMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_CLAIM_KEY_MISMATCH
            }
            ClaimsInvalidReason::InvalidClaimType => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_INVALID_CLAIM_TYPE
            }
            ClaimsInvalidReason::EmptyEncoding => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_EMPTY_ENCODING
            }
            ClaimsInvalidReason::InvalidDisclosureMode => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_INVALID_DISCLOSURE_MODE
            }
            ClaimsInvalidReason::InvalidClaimPath => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_INVALID_CLAIM_PATH
            }
            ClaimsInvalidReason::InvalidClaimPathSegment => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_INVALID_CLAIM_PATH_SEGMENT
            }
            ClaimsInvalidReason::ClaimPathTooLong => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_CLAIM_PATH_TOO_LONG
            }
            ClaimsInvalidReason::ClaimPathTooDeep => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_CLAIM_PATH_TOO_DEEP
            }
            ClaimsInvalidReason::WildcardClaimPathNotAllowed => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_WILDCARD_CLAIM_PATH_NOT_ALLOWED
            }
            ClaimsInvalidReason::ParentChildClaimPathConflict => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_PARENT_CHILD_CLAIM_PATH_CONFLICT
            }
            ClaimsInvalidReason::ClaimPayloadRootNotObject => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_PAYLOAD_ROOT_NOT_OBJECT
            }
            ClaimsInvalidReason::ClaimValueTypeMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_VALUE_TYPE_MISMATCH
            }
            ClaimsInvalidReason::ClaimValueLimitExceeded => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_VALUE_LIMIT_EXCEEDED
            }
            ClaimsInvalidReason::InvalidDecimal => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_INVALID_DECIMAL
            }
            ClaimsInvalidReason::InvalidDate => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_INVALID_DATE
            }
            ClaimsInvalidReason::InvalidDateTime => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_INVALID_DATE_TIME
            }
            ClaimsInvalidReason::DuplicateClaimName => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_DUPLICATE_CLAIM_NAME
            }
            ClaimsInvalidReason::DuplicateClaimPath => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_DUPLICATE_CLAIM_PATH
            }
            ClaimsInvalidReason::ConfusableClaimName => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_CONFUSABLE_CLAIM_NAME
            }
            ClaimsInvalidReason::InvalidClaimPayloadJson => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_INVALID_PAYLOAD_JSON
            }
            ClaimsInvalidReason::TooManyClaims => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_TOO_MANY_CLAIMS
            }
            ClaimsInvalidReason::ClaimIdTooLong => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_CLAIM_ID_TOO_LONG
            }
            ClaimsInvalidReason::TooManyPredicates => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_TOO_MANY_PREDICATES
            }
            ClaimsInvalidReason::InvalidCommitmentMaterial => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_INVALID_COMMITMENT_MATERIAL
            }
            ClaimsInvalidReason::InvalidCommitmentDomainTags => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_INVALID_COMMITMENT_DOMAIN_TAGS
            }
            ClaimsInvalidReason::InvalidPrivateBundleTree => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_INVALID_PRIVATE_BUNDLE_TREE
            }
            ClaimsInvalidReason::UnsupportedCommitmentHash => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_UNSUPPORTED_COMMITMENT_HASH
            }
            ClaimsInvalidReason::UnsupportedCommitmentEncoding => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_UNSUPPORTED_COMMITMENT_ENCODING
            }
            ClaimsInvalidReason::InvalidCommitmentProof => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_INVALID_COMMITMENT_PROOF
            }
            ClaimsInvalidReason::InvalidClaimNamespace => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_INVALID_NAMESPACE
            }
            ClaimsInvalidReason::InvalidClaimSensitivity => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_INVALID_SENSITIVITY
            }
            ClaimsInvalidReason::InvalidClaimDisplayMetadata => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_INVALID_DISPLAY_METADATA
            }
            ClaimsInvalidReason::InvalidCredentialFormatMapping => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_INVALID_FORMAT_MAPPING
            }
            ClaimsInvalidReason::AuthoredClaimMetadataLimitExceeded => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_METADATA_LIMIT_EXCEEDED
            }
        }
    }
}

impl From<ClaimsError> for IdentityCoreErrorReason {
    fn from(error: ClaimsError) -> Self {
        match error {
            ClaimsError::Upstream(failure) => failure.context(),
            ClaimsError::InvalidInput(reason) => reason.into(),
            ClaimsError::UnknownClaim => Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_UNKNOWN_CLAIM,
            ClaimsError::DisclosureNotAllowed => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_DISCLOSURE_NOT_ALLOWED
            }
            ClaimsError::PredicateNotAllowed => {
                Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_PREDICATE_NOT_ALLOWED
            }
        }
    }
}

#[cfg(test)]
#[path = "error_proto_error_tests.rs"]
mod proto_error_tests;

impl reallyme_ssi_proto::upstream_failure::StackErrorSource for ClaimsError {
    fn upstream_failure(&self) -> Option<reallyme_ssi_proto::upstream_failure::UpstreamFailure> {
        match self {
            Self::Upstream(failure) => Some(*failure),
            Self::InvalidInput(..)
            | Self::UnknownClaim
            | Self::DisclosureNotAllowed
            | Self::PredicateNotAllowed => None,
        }
    }
}

include!("generated/error_methods_api.rs");

impl ClaimsError {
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

impl From<ClaimsError>
    for reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError
{
    fn from(error: ClaimsError) -> Self {
        if let Some(failure) =
            reallyme_ssi_proto::upstream_failure::StackErrorSource::upstream_failure(&error)
        {
            return failure.into();
        }
        reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason::from(error).into()
    }
}
