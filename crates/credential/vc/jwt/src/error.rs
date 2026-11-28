// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

/// Typed failures returned by JWT VC operations.
#[derive(Debug, Error)]
pub enum VcJwtError {
    /// Component-owned failure with an explicit SSI interpretation.
    #[error("upstream component failure")]
    Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure),

    /// JWT encoding, decoding, or signature processing failed.
    #[error("jwt error")]
    Jwt,

    /// The JWT payload is not a valid VC-JWT credential.
    #[error("invalid vc-jwt payload")]
    InvalidPayload,

    /// A base64url component is malformed.
    #[error("base64url error")]
    Base64Url,

    /// The embedded credential model failed validation.
    #[error("vc core error")]
    VcCore,

    /// A required VC-JWT claim is absent.
    #[error("missing field")]
    MissingField,

    /// Verification options carried a zero or otherwise invalid current time,
    /// or a clock skew above the supported maximum.
    #[error("invalid vc-jwt verification time")]
    InvalidVerificationTime,

    /// A temporal claim is not a non-negative NumericDate, `exp` does not
    /// follow `nbf`, or `iat` lies in the future beyond the tolerated skew.
    #[error("invalid vc-jwt temporal claim")]
    InvalidTemporalClaim,

    /// The credential `exp` claim is at or before the verification time.
    #[error("vc-jwt credential expired")]
    CredentialExpired,

    /// The credential `nbf` claim is after the verification time.
    #[error("vc-jwt credential not yet valid")]
    CredentialNotYetValid,
}

impl From<VcJwtError> for IdentityCoreErrorReason {
    fn from(reason: VcJwtError) -> Self {
        match reason {
            VcJwtError::Upstream(failure) => failure.context(),
            VcJwtError::Jwt => IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_JWT_JWT,
            VcJwtError::InvalidPayload
            | VcJwtError::InvalidVerificationTime
            | VcJwtError::InvalidTemporalClaim
            | VcJwtError::CredentialExpired
            | VcJwtError::CredentialNotYetValid => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_JWT_INVALID_PAYLOAD
            }
            VcJwtError::Base64Url => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_JWT_BASE64URL
            }
            VcJwtError::VcCore => IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_JWT_CORE,
            VcJwtError::MissingField => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_VC_JWT_MISSING_FIELD
            }
        }
    }
}

#[cfg(test)]
#[path = "error_proto_error_tests.rs"]
mod proto_error_tests;

impl reallyme_ssi_proto::upstream_failure::StackErrorSource for VcJwtError {
    fn upstream_failure(&self) -> Option<reallyme_ssi_proto::upstream_failure::UpstreamFailure> {
        match self {
            Self::Upstream(failure) => Some(*failure),
            Self::Jwt
            | Self::InvalidPayload
            | Self::Base64Url
            | Self::VcCore
            | Self::MissingField
            | Self::InvalidVerificationTime
            | Self::InvalidTemporalClaim
            | Self::CredentialExpired
            | Self::CredentialNotYetValid => None,
        }
    }
}

impl VcJwtError {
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

impl From<VcJwtError>
    for reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError
{
    fn from(error: VcJwtError) -> Self {
        if let Some(failure) =
            reallyme_ssi_proto::upstream_failure::StackErrorSource::upstream_failure(&error)
        {
            return failure.into();
        }
        reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason::from(error).into()
    }
}
