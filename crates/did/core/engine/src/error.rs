// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;

use crate::wire::{CoreHistoryError, CoreHistoryErrorReason};

impl From<CoreHistoryError> for IdentityCoreErrorReason {
    fn from(error: CoreHistoryError) -> Self {
        // A missing quorum and a bad signature are both failed attestations.
        // The wire response must not imply that an individual key was tried.
        match error.reason {
            CoreHistoryErrorReason::Identifier => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_METHOD_IDENTIFIER
            }
            CoreHistoryErrorReason::Limit => {
                Self::IDENTITY_CORE_ERROR_REASON_RESOURCE_LIMIT_EXCEEDED
            }
            CoreHistoryErrorReason::Encoding => Self::IDENTITY_CORE_ERROR_REASON_INVALID_ENCODING,
            CoreHistoryErrorReason::Commitment => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_DOCUMENT
            }
            CoreHistoryErrorReason::Transition => Self::IDENTITY_CORE_ERROR_REASON_INVALID_STATE,
            CoreHistoryErrorReason::Policy => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_UPDATE_POLICY
            }
            CoreHistoryErrorReason::Attestation => Self::IDENTITY_CORE_ERROR_REASON_INVALID_PROOF,
        }
    }
}

include!("generated/error_models_api.rs");

include!("generated/error_domain_api.rs");

impl From<CanonicalStateViolation> for IdentityCoreErrorReason {
    fn from(violation: CanonicalStateViolation) -> Self {
        match violation {
            CanonicalStateViolation::SequenceOutOfRange
            | CanonicalStateViolation::ThresholdOutOfRange => {
                Self::IDENTITY_CORE_ERROR_REASON_ARITHMETIC_OVERFLOW
            }
            CanonicalStateViolation::UnsupportedVerificationMethodAlgorithm
            | CanonicalStateViolation::InvalidAuthenticationAlgorithm
            | CanonicalStateViolation::InvalidAssertionAlgorithm
            | CanonicalStateViolation::InvalidKeyAgreementAlgorithm => {
                Self::IDENTITY_CORE_ERROR_REASON_UNSUPPORTED_ALGORITHM
            }
            CanonicalStateViolation::UnsupportedDomainVerification => {
                Self::IDENTITY_CORE_ERROR_REASON_UNSUPPORTED_FORMAT
            }
            CanonicalStateViolation::MissingVerificationMethodAlgorithm
            | CanonicalStateViolation::MissingAuthenticationMethod
            | CanonicalStateViolation::MissingAssertionMethod
            | CanonicalStateViolation::MissingKeyAgreementMethod
            | CanonicalStateViolation::MissingInvocationMethod => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_VERIFICATION_METHOD
            }
            CanonicalStateViolation::ServiceEndpointNumber
            | CanonicalStateViolation::GenesisNonce
            | CanonicalStateViolation::EmptyCoreCbor
            | CanonicalStateViolation::CborEncoding
            | CanonicalStateViolation::UnsupportedCborValue
            | CanonicalStateViolation::InvalidCreatePreconditions
            | CanonicalStateViolation::InvalidControllerDid
            | CanonicalStateViolation::GenesisIdentifierMismatch
            | CanonicalStateViolation::MissingProofCreated
            | CanonicalStateViolation::KeypairGeneration
            | CanonicalStateViolation::MultikeyEncoding => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_DOCUMENT
            }
        }
    }
}

impl From<DidCoreError> for IdentityCoreErrorReason {
    fn from(error: DidCoreError) -> Self {
        match error {
            DidCoreError::Upstream(failure) => failure.context(),
            DidCoreError::InvalidCanonicalState(violation) => violation.into(),
            DidCoreError::HashingFailed => Self::IDENTITY_CORE_ERROR_REASON_CANONICALIZATION_FAILED,
            DidCoreError::InvalidCid => Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_DOCUMENT,
            DidCoreError::InternalInvariant => Self::IDENTITY_CORE_ERROR_REASON_INVALID_STATE,
            DidCoreError::MissingPrivateKey => Self::IDENTITY_CORE_ERROR_REASON_INVALID_SIGNATURE,
            DidCoreError::PolicyViolation => Self::IDENTITY_CORE_ERROR_REASON_POLICY_VIOLATION,
        }
    }
}

#[cfg(test)]
#[path = "error_proto_error_tests.rs"]
mod proto_error_tests;

impl reallyme_ssi_proto::upstream_failure::StackErrorSource for DidCoreError {
    fn upstream_failure(&self) -> Option<reallyme_ssi_proto::upstream_failure::UpstreamFailure> {
        match self {
            Self::Upstream(failure) => Some(*failure),
            Self::InvalidCanonicalState(..)
            | Self::HashingFailed
            | Self::InvalidCid
            | Self::InternalInvariant
            | Self::MissingPrivateKey
            | Self::PolicyViolation => None,
        }
    }
}

include!("generated/error_methods_api.rs");

impl DidCoreError {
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

impl From<DidCoreError>
    for reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError
{
    fn from(error: DidCoreError) -> Self {
        if let Some(failure) =
            reallyme_ssi_proto::upstream_failure::StackErrorSource::upstream_failure(&error)
        {
            return failure.into();
        }
        reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason::from(error).into()
    }
}
