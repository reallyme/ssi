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

include!("generated/envelope_models_api.rs");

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

include!("generated/envelope_operations_api.rs");

const fn jwt_vc_envelope_status_impl() -> JwtVcEnvelopeStatus {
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

include!("generated/envelope_methods_api.rs");

impl JwtVcEnvelopeError {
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
