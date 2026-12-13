// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;

/// Errors that can occur while applying an authorized DID core update.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum UpdateError {
    /// Upstream component rejected the authorized update operation.
    #[error("upstream component failure")]
    Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure),
    /// The proposed document sequence does not advance exactly once.
    #[error("invalid update sequence")]
    InvalidSequence,

    /// The proposed `prev` CID does not point at the previous core.
    #[error("prev CID does not match previous document")]
    InvalidPrev,

    /// Rotating a verification method required key material that was not provided.
    #[error("missing rotated key material")]
    MissingRotatedKey,

    /// A rotation request referenced a verification method outside the document.
    #[error("unknown verification method")]
    UnknownVerificationMethod,

    /// Removing the method would invalidate a verification relationship or update policy.
    #[error("verification method is still referenced")]
    VerificationMethodInUse,

    /// The resulting DID Document does not satisfy a required algorithm profile.
    #[error("required algorithm not satisfied")]
    UnsatisfiedRequiredAlgorithm,

    /// A domain-verification entry is malformed after update.
    #[error("invalid domain verification entry")]
    InvalidDomainVerification,

    /// The update policy rejects the requested update.
    #[error("update policy violation")]
    PolicyViolation,

    /// A proposed update carried an invalid core attestation.
    #[error("invalid update attestation")]
    InvalidAttestation,

    /// A controller replacement is empty, invalid, or leaves the set unchanged.
    #[error("invalid controller replacement")]
    InvalidControllerReplacement,

    /// The proposed state is internally inconsistent.
    #[error("invalid update state")]
    InvalidState,
}

impl From<UpdateError> for IdentityCoreErrorReason {
    fn from(error: UpdateError) -> Self {
        match error {
            UpdateError::Upstream(failure) => failure.context(),
            UpdateError::PolicyViolation | UpdateError::VerificationMethodInUse => {
                Self::IDENTITY_CORE_ERROR_REASON_POLICY_VIOLATION
            }
            UpdateError::InvalidAttestation => Self::IDENTITY_CORE_ERROR_REASON_INVALID_SIGNATURE,
            UpdateError::UnknownVerificationMethod => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_VERIFICATION_METHOD
            }
            UpdateError::UnsatisfiedRequiredAlgorithm => {
                Self::IDENTITY_CORE_ERROR_REASON_UNSUPPORTED_ALGORITHM
            }
            UpdateError::InvalidDomainVerification | UpdateError::InvalidControllerReplacement => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_DOCUMENT
            }
            UpdateError::InvalidSequence
            | UpdateError::InvalidPrev
            | UpdateError::MissingRotatedKey
            | UpdateError::InvalidState => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_UPDATE_POLICY
            }
        }
    }
}

impl reallyme_ssi_proto::upstream_failure::StackErrorSource for UpdateError {
    fn upstream_failure(&self) -> Option<reallyme_ssi_proto::upstream_failure::UpstreamFailure> {
        match self {
            Self::Upstream(failure) => Some(*failure),
            Self::InvalidSequence
            | Self::InvalidPrev
            | Self::MissingRotatedKey
            | Self::UnknownVerificationMethod
            | Self::VerificationMethodInUse
            | Self::UnsatisfiedRequiredAlgorithm
            | Self::InvalidDomainVerification
            | Self::PolicyViolation
            | Self::InvalidAttestation
            | Self::InvalidControllerReplacement
            | Self::InvalidState => None,
        }
    }
}
impl UpdateError {
    /// Retains origin when reinterpreting an engine operation as an update failure.
    pub(crate) fn from_component(
        source: impl reallyme_ssi_proto::upstream_failure::StackErrorSource,
        context: Self,
    ) -> Self {
        match source.upstream_failure() {
            Some(failure) => Self::Upstream(failure.with_context(context.into())),
            None => context,
        }
    }
}
impl From<UpdateError>
    for reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError
{
    fn from(error: UpdateError) -> Self {
        match reallyme_ssi_proto::upstream_failure::StackErrorSource::upstream_failure(&error) { Some(failure) => failure.into(), None => reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason::from(error).into() }
    }
}
