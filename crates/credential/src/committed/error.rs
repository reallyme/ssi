// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0
use thiserror::Error;

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

include!("generated/error_models_api.rs");

impl From<VcError> for IdentityCoreErrorReason {
    fn from(reason: VcError) -> Self {
        match reason {
            VcError::Upstream(failure) => failure.context(),
            VcError::Canonicalization => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_CANONICALIZATION
            }
            VcError::InvalidCredential => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_INVALID_CREDENTIAL
            }
            VcError::ClaimValueNotCanonical => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_INVALID_CREDENTIAL
            }
            VcError::UnsupportedProfile => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_UNSUPPORTED_PROFILE
            }
            VcError::ProofBindingMismatch => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_PROOF_BINDING_MISMATCH
            }
            VcError::ProofBindingTrustedIssuerMismatch => IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_PROOF_BINDING_TRUSTED_ISSUER_MISMATCH,
            VcError::ProofBindingSignatureInvalid => IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_PROOF_BINDING_SIGNATURE_INVALID,
            VcError::EntropyUnavailable => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_API_ISSUANCE_FAILED
            }
        }
    }
}

#[cfg(test)]
#[path = "error_proto_error_tests.rs"]
mod proto_error_tests;

impl reallyme_ssi_proto::upstream_failure::StackErrorSource for VcError {
    fn upstream_failure(&self) -> Option<reallyme_ssi_proto::upstream_failure::UpstreamFailure> {
        match self {
            Self::Upstream(failure) => Some(*failure),
            Self::Canonicalization
            | Self::InvalidCredential
            | Self::ClaimValueNotCanonical
            | Self::UnsupportedProfile
            | Self::ProofBindingMismatch
            | Self::ProofBindingTrustedIssuerMismatch
            | Self::ProofBindingSignatureInvalid
            | Self::EntropyUnavailable => None,
        }
    }
}

include!("generated/error_methods_api.rs");

impl VcError {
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

impl From<VcError>
    for reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError
{
    fn from(error: VcError) -> Self {
        if let Some(failure) =
            reallyme_ssi_proto::upstream_failure::StackErrorSource::upstream_failure(&error)
        {
            return failure.into();
        }
        reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason::from(error).into()
    }
}
