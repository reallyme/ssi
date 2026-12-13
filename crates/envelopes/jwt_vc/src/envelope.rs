// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

/// JWT-VC claim validation entry points.
#[path = "claims.rs"]
pub mod claims;
/// JWT-VC issuance entry points.
#[path = "issue.rs"]
pub mod issue;
/// JWT-VC temporal claim validation against the verifier's clock.
#[path = "validate_temporal.rs"]
mod validate_temporal;
/// JWT-VC verification entry points.
#[path = "verify.rs"]
pub mod verify;

pub use claims::{validate_jwt_vc_claims, JwtVcPayload};
pub use issue::{issue_jwt_vc, issue_jwt_vc_with_signer, JwtVcIssueInput};
pub use validate_temporal::MAX_JWT_VC_CLOCK_SKEW_SECONDS;
pub use verify::{verify_jwt_vc, JwtVcVerificationOptions, VerifiedJwtVc};

/// Current implementation status for JWT-VC envelope support.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JwtVcEnvelopeStatus {
    /// JWT-VC issue and verify paths are available for canonical credential
    /// bytes and optional protobuf transport bytes.
    Implemented,
}

/// Error for JWT-VC envelope operations.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum JwtVcEnvelopeError {
    /// Component-owned failure with an explicit SSI interpretation.
    #[error("upstream component failure")]
    Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure),

    /// Required JWT-VC input was absent or empty.
    #[error("invalid JWT-VC input")]
    InvalidInput,

    /// Decoded JWT-VC claims are structurally invalid.
    #[error("invalid JWT-VC payload")]
    InvalidPayload,

    /// Base64url-encoded credential bytes could not be decoded.
    #[error("invalid JWT-VC credential encoding")]
    InvalidCredentialEncoding,

    /// Decoded credential bytes were not one canonical, bounded DAG-CBOR value.
    #[error("invalid JWT-VC credential CBOR")]
    InvalidCredentialCbor,

    /// An encoded credential transport exceeded its pre-decode resource ceiling.
    #[error("JWT-VC credential resource limit exceeded")]
    ResourceLimit,

    /// JOSE signing or verification failed.
    #[error("JWT-VC JOSE operation failed")]
    Jwt,

    /// Verification options carried a zero or otherwise invalid current time,
    /// or a clock skew above the supported maximum.
    #[error("invalid JWT-VC verification time")]
    InvalidVerificationTime,

    /// A temporal claim is not a non-negative NumericDate or `iat` lies in
    /// the future beyond the tolerated clock skew.
    #[error("invalid JWT-VC temporal claim")]
    InvalidTemporalClaim,

    /// The credential `exp` claim is at or before the verification time.
    #[error("JWT-VC credential expired")]
    CredentialExpired,

    /// The credential `nbf` claim is after the verification time.
    #[error("JWT-VC credential not yet valid")]
    CredentialNotYetValid,
}

impl From<JwtVcEnvelopeError> for IdentityCoreErrorReason {
    fn from(reason: JwtVcEnvelopeError) -> Self {
        match reason {
            JwtVcEnvelopeError::Upstream(failure) => failure.context(),
            JwtVcEnvelopeError::InvalidInput | JwtVcEnvelopeError::InvalidVerificationTime => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_JWT_VC_ENVELOPE_INVALID_INPUT
            }
            JwtVcEnvelopeError::InvalidPayload
            | JwtVcEnvelopeError::InvalidTemporalClaim
            | JwtVcEnvelopeError::CredentialExpired
            | JwtVcEnvelopeError::CredentialNotYetValid => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_JWT_VC_ENVELOPE_INVALID_PAYLOAD
            }
            JwtVcEnvelopeError::InvalidCredentialEncoding => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_JWT_VC_ENVELOPE_INVALID_CREDENTIAL_ENCODING
            }
            JwtVcEnvelopeError::InvalidCredentialCbor => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_JWT_VC_ENVELOPE_INVALID_PAYLOAD
            }
            JwtVcEnvelopeError::ResourceLimit => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_RESOURCE_LIMIT_EXCEEDED
            }
            JwtVcEnvelopeError::Jwt => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_JWT_VC_ENVELOPE_JWT
            }
        }
    }
}

/// Return the current implementation status for the JWT-VC envelope family.
pub const fn jwt_vc_envelope_status() -> JwtVcEnvelopeStatus {
    JwtVcEnvelopeStatus::Implemented
}

impl From<reallyme_codec::base64url::Base64UrlError> for JwtVcEnvelopeError {
    fn from(error: reallyme_codec::base64url::Base64UrlError) -> Self {
        Self::Upstream(identity_core_primitives::map_codec_error::base64url(
            error,
            Self::InvalidCredentialEncoding.into(),
        ))
    }
}

impl From<reallyme_jose::jwt::JwtError> for JwtVcEnvelopeError {
    fn from(error: reallyme_jose::jwt::JwtError) -> Self {
        Self::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
            error.reason(),
            Self::Jwt.into(),
        ))
    }
}

#[cfg(test)]
#[path = "lib_proto_error_tests.rs"]
mod proto_error_tests;

impl reallyme_ssi_proto::upstream_failure::StackErrorSource for JwtVcEnvelopeError {
    fn upstream_failure(&self) -> Option<reallyme_ssi_proto::upstream_failure::UpstreamFailure> {
        match self {
            Self::Upstream(failure) => Some(*failure),
            Self::InvalidInput
            | Self::InvalidPayload
            | Self::InvalidCredentialEncoding
            | Self::InvalidCredentialCbor
            | Self::ResourceLimit
            | Self::Jwt
            | Self::InvalidVerificationTime
            | Self::InvalidTemporalClaim
            | Self::CredentialExpired
            | Self::CredentialNotYetValid => None,
        }
    }
}

impl JwtVcEnvelopeError {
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

impl From<JwtVcEnvelopeError>
    for reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError
{
    fn from(error: JwtVcEnvelopeError) -> Self {
        if let Some(failure) =
            reallyme_ssi_proto::upstream_failure::StackErrorSource::upstream_failure(&error)
        {
            return failure.into();
        }
        reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason::from(error).into()
    }
}
