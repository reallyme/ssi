// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0
use thiserror::Error;

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

/// Typed failures returned by committed-credential operations.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum VcError {
    /// Component-owned failure retained with its local protocol interpretation.
    #[error("upstream component failure")]
    Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure),

    /// Canonical CBOR encoding failed.
    #[error("canonicalization failed")]
    Canonicalization,

    /// Invalid credential model.
    #[error("invalid credential")]
    InvalidCredential,

    /// A disclosed claim value cannot be represented by the RFC 8785
    /// canonical JSON profile used by this commitment format.
    #[error("claim value is outside the canonical JSON profile")]
    ClaimValueNotCanonical,

    /// Unsupported or inconsistent credential profile.
    #[error("unsupported credential profile")]
    UnsupportedProfile,

    /// Proof material does not describe the credential and holder bundle with
    /// which it was presented.
    #[error("credential proof binding mismatch")]
    ProofBindingMismatch,

    /// The issuer key embedded in the credential does not match the key
    /// selected by the caller's trust decision.
    #[error("credential proof binding issuer mismatch")]
    ProofBindingTrustedIssuerMismatch,

    /// An issuer signature authenticating proof-binding material is invalid.
    #[error("credential proof binding signature invalid")]
    ProofBindingSignatureInvalid,

    /// Credential issuance could not obtain acceptable entropy.
    ///
    /// The public message deliberately does not distinguish an unavailable
    /// system RNG from repeated invalid output, because backend details must
    /// not cross the credential boundary.
    #[error("credential issuance failed")]
    EntropyUnavailable,
}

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

impl VcError {
    /// Reinterprets a local operation without discarding component provenance.
    pub fn from_component(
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
