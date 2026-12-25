// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

include!("generated/error_models_api.rs");

impl From<SiopVerifierError> for IdentityCoreErrorReason {
    fn from(reason: SiopVerifierError) -> Self {
        match reason {
            SiopVerifierError::Upstream(failure) => failure.context(),
            SiopVerifierError::InvalidInput => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_SIOP_VERIFIER_INVALID_INPUT
            }
            SiopVerifierError::InvalidSignature => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_SIOP_VERIFIER_INVALID_SIGNATURE
            }
            SiopVerifierError::Expired => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_SIOP_VERIFIER_EXPIRED
            }
            SiopVerifierError::AudienceMismatch => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_SIOP_VERIFIER_AUDIENCE_MISMATCH
            }
            SiopVerifierError::NonceMismatch => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_SIOP_VERIFIER_NONCE_MISMATCH
            }
            SiopVerifierError::SubjectMismatch => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_SIOP_VERIFIER_INVALID_SIGNATURE
            }
            SiopVerifierError::StateMismatch => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_INVALID_STATE
            }
        }
    }
}

#[cfg(test)]
#[path = "error_proto_error_tests.rs"]
mod proto_error_tests;

impl reallyme_ssi_proto::upstream_failure::StackErrorSource for SiopVerifierError {
    fn upstream_failure(&self) -> Option<reallyme_ssi_proto::upstream_failure::UpstreamFailure> {
        match self {
            Self::Upstream(failure) => Some(*failure),
            Self::InvalidInput
            | Self::InvalidSignature
            | Self::Expired
            | Self::AudienceMismatch
            | Self::NonceMismatch
            | Self::SubjectMismatch
            | Self::StateMismatch => None,
        }
    }
}

include!("generated/error_methods_api.rs");

impl SiopVerifierError {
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

impl From<SiopVerifierError>
    for reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError
{
    fn from(error: SiopVerifierError) -> Self {
        if let Some(failure) =
            reallyme_ssi_proto::upstream_failure::StackErrorSource::upstream_failure(&error)
        {
            return failure.into();
        }
        reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason::from(error).into()
    }
}
