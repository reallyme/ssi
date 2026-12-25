// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_did_method_web::{DidWebError, DidWebErrorReason};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

include!("generated/error_models_api.rs");

impl From<DidApiError> for IdentityCoreErrorReason {
    fn from(error: DidApiError) -> Self {
        match error {
            DidApiError::Upstream(failure) => failure.context(),
            DidApiError::UnsupportedDidMethod => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_UNSUPPORTED_METHOD
            }
            DidApiError::UnsupportedAlgorithm => {
                Self::IDENTITY_CORE_ERROR_REASON_UNSUPPORTED_ALGORITHM
            }
            DidApiError::ProviderCapabilityUnsupported => {
                Self::IDENTITY_CORE_ERROR_REASON_BACKEND_UNAVAILABLE
            }
            DidApiError::ResolutionAssuranceInsufficient => {
                Self::IDENTITY_CORE_ERROR_REASON_BACKEND_UNAVAILABLE
            }
            DidApiError::InvalidDid
            | DidApiError::UnsupportedDidUrl
            | DidApiError::DidEbsiDocumentMismatch
            | DidApiError::DidEbsiDocumentInvalid
            | DidApiError::DidEbsiTimelineInvalid
            | DidApiError::DidEbsiRollbackDetected
            | DidApiError::DidEbsiRegistryFailure
            | DidApiError::ResolutionResultInvalid
            | DidApiError::CreationResultInvalid
            | DidApiError::UpdateRequestInvalid
            | DidApiError::UpdateResultInvalid
            | DidApiError::DeactivationRequestInvalid
            | DidApiError::DeactivationResultInvalid
            | DidApiError::KeyRotationRequestInvalid
            | DidApiError::KeyRotationResultInvalid
            | DidApiError::RelationshipKeyRotationRequestInvalid
            | DidApiError::RelationshipKeyRotationResultInvalid
            | DidApiError::CompromisedKeyReplacementRequestInvalid
            | DidApiError::CompromisedKeyReplacementResultInvalid
            | DidApiError::AllKeyRotationRequestInvalid
            | DidApiError::AllKeyRotationResultInvalid
            | DidApiError::UnsupportedDidRelationship => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_DOCUMENT
            }
            DidApiError::InvalidDidUrl => Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_URL,
            DidApiError::DidUrlFragmentNotFound => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_RESOURCE_NOT_FOUND
            }
            DidApiError::PolicyViolation => Self::IDENTITY_CORE_ERROR_REASON_POLICY_VIOLATION,
            DidApiError::DidWeb(reason) => reason.into(),
            DidApiError::ProtoEncodeFailed | DidApiError::BrotliEncodeFailed => {
                Self::IDENTITY_CORE_ERROR_REASON_SERIALIZATION_FAILED
            }
            DidApiError::ProtoDecodeFailed | DidApiError::BrotliDecodeFailed => {
                Self::IDENTITY_CORE_ERROR_REASON_INVALID_ENCODING
            }
            DidApiError::UpdateRejected => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_UPDATE_POLICY
            }
            DidApiError::RelationshipAssignmentInvalid => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_DOCUMENT
            }
            DidApiError::VerificationMethodSelectionRequired
            | DidApiError::MessagingPreKeyDiscoveryInvalid
            | DidApiError::MessagingPreKeyDesignationInvalid
            | DidApiError::MessagingPreKeyRotationInvalid => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_DOCUMENT
            }
            DidApiError::KeyRelationshipAssignmentRequestInvalid
            | DidApiError::KeyRelationshipAssignmentResultInvalid
            | DidApiError::MissingGenesisNonce
            | DidApiError::MissingVerificationMethodAlgorithm
            | DidApiError::MissingVerificationMethods
            | DidApiError::VerificationMethodNotFound
            | DidApiError::RotationRequiresCreated
            | DidApiError::MissingOldDocumentId
            | DidApiError::MissingUpdatePolicy
            | DidApiError::EngineFailure => Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_DOCUMENT,
        }
    }
}

impl From<DidWebError> for DidApiError {
    fn from(error: DidWebError) -> Self {
        Self::DidWeb(error.reason)
    }
}

#[cfg(test)]
#[path = "error_proto_error_tests.rs"]
mod proto_error_tests;

impl reallyme_ssi_proto::upstream_failure::StackErrorSource for DidApiError {
    fn upstream_failure(&self) -> Option<reallyme_ssi_proto::upstream_failure::UpstreamFailure> {
        match self {
            Self::Upstream(failure) => Some(*failure),
            Self::UnsupportedDidMethod
            | Self::InvalidDid
            | Self::InvalidDidUrl
            | Self::DidWeb(..)
            | Self::DidEbsiDocumentMismatch
            | Self::DidEbsiDocumentInvalid
            | Self::DidEbsiTimelineInvalid
            | Self::DidEbsiRollbackDetected
            | Self::DidEbsiRegistryFailure
            | Self::UnsupportedDidUrl
            | Self::DidUrlFragmentNotFound
            | Self::ResolutionResultInvalid
            | Self::ResolutionAssuranceInsufficient
            | Self::CreationResultInvalid
            | Self::UpdateRequestInvalid
            | Self::UpdateResultInvalid
            | Self::DeactivationRequestInvalid
            | Self::DeactivationResultInvalid
            | Self::KeyRotationRequestInvalid
            | Self::KeyRotationResultInvalid
            | Self::RelationshipKeyRotationRequestInvalid
            | Self::RelationshipKeyRotationResultInvalid
            | Self::CompromisedKeyReplacementRequestInvalid
            | Self::CompromisedKeyReplacementResultInvalid
            | Self::AllKeyRotationRequestInvalid
            | Self::AllKeyRotationResultInvalid
            | Self::KeyRelationshipAssignmentRequestInvalid
            | Self::KeyRelationshipAssignmentResultInvalid
            | Self::MissingGenesisNonce
            | Self::MissingVerificationMethodAlgorithm
            | Self::UnsupportedAlgorithm
            | Self::UnsupportedDidRelationship
            | Self::ProviderCapabilityUnsupported
            | Self::MissingVerificationMethods
            | Self::VerificationMethodNotFound
            | Self::VerificationMethodSelectionRequired
            | Self::RotationRequiresCreated
            | Self::MissingOldDocumentId
            | Self::MissingUpdatePolicy
            | Self::EngineFailure
            | Self::PolicyViolation
            | Self::UpdateRejected
            | Self::RelationshipAssignmentInvalid
            | Self::MessagingPreKeyDiscoveryInvalid
            | Self::MessagingPreKeyDesignationInvalid
            | Self::MessagingPreKeyRotationInvalid
            | Self::ProtoEncodeFailed
            | Self::ProtoDecodeFailed
            | Self::BrotliEncodeFailed
            | Self::BrotliDecodeFailed => None,
        }
    }
}

include!("generated/error_methods_api.rs");

impl DidApiError {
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

impl From<DidApiError>
    for reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError
{
    fn from(error: DidApiError) -> Self {
        if let Some(failure) =
            reallyme_ssi_proto::upstream_failure::StackErrorSource::upstream_failure(&error)
        {
            return failure.into();
        }
        reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason::from(error).into()
    }
}
