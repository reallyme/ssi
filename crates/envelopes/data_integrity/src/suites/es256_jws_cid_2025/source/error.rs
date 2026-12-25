// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

include!("generated/error_models_api.rs");

impl From<Es256JwsCid2025Error> for IdentityCoreErrorReason {
    fn from(reason: Es256JwsCid2025Error) -> Self {
        match reason {
            Es256JwsCid2025Error::Upstream(failure) => failure.context(),
            Es256JwsCid2025Error::InvalidInput => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_ES256_JWS_CID_2025_INVALID_INPUT
            }
            Es256JwsCid2025Error::BadProofType => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_ES256_JWS_CID_2025_BAD_PROOF_TYPE
            }
            Es256JwsCid2025Error::BadCryptosuite => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_ES256_JWS_CID_2025_BAD_CRYPTOSUITE
            }
            Es256JwsCid2025Error::MissingVerificationMethod => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_ES256_JWS_CID_2025_MISSING_VERIFICATION_METHOD
            }
            Es256JwsCid2025Error::MissingJws => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_ES256_JWS_CID_2025_MISSING_JWS
            }
            Es256JwsCid2025Error::VerificationMethodNotAllowed => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_ES256_JWS_CID_2025_VERIFICATION_METHOD_NOT_ALLOWED
            }
            Es256JwsCid2025Error::VerificationMethodNotFound => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_ES256_JWS_CID_2025_VERIFICATION_METHOD_NOT_FOUND
            }
            Es256JwsCid2025Error::InvalidMultikey => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_ES256_JWS_CID_2025_INVALID_MULTIKEY
            }
            Es256JwsCid2025Error::WrongAlgorithm => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_ES256_JWS_CID_2025_WRONG_ALGORITHM
            }
            Es256JwsCid2025Error::MalformedJws => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_ES256_JWS_CID_2025_MALFORMED_JWS
            }
            Es256JwsCid2025Error::BadJwsHeader => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_ES256_JWS_CID_2025_BAD_JWS_HEADER
            }
            Es256JwsCid2025Error::PayloadMismatch => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_ES256_JWS_CID_2025_PAYLOAD_MISMATCH
            }
            Es256JwsCid2025Error::BadSignatureEncoding => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_ES256_JWS_CID_2025_BAD_SIGNATURE_ENCODING
            }
            Es256JwsCid2025Error::SignFailed => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_ES256_JWS_CID_2025_SIGN_FAILED
            }
            Es256JwsCid2025Error::VerifyFailed => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_ES256_JWS_CID_2025_VERIFY_FAILED
            }
        }
    }
}

#[cfg(test)]
#[path = "error_proto_error_tests.rs"]
mod proto_error_tests;

impl reallyme_ssi_proto::upstream_failure::StackErrorSource for Es256JwsCid2025Error {
    fn upstream_failure(&self) -> Option<reallyme_ssi_proto::upstream_failure::UpstreamFailure> {
        match self {
            Self::Upstream(failure) => Some(*failure),
            Self::InvalidInput
            | Self::BadProofType
            | Self::BadCryptosuite
            | Self::MissingVerificationMethod
            | Self::MissingJws
            | Self::VerificationMethodNotAllowed
            | Self::VerificationMethodNotFound
            | Self::InvalidMultikey
            | Self::WrongAlgorithm
            | Self::MalformedJws
            | Self::BadJwsHeader
            | Self::PayloadMismatch
            | Self::BadSignatureEncoding
            | Self::SignFailed
            | Self::VerifyFailed => None,
        }
    }
}

include!("generated/error_methods_api.rs");

impl Es256JwsCid2025Error {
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

impl From<Es256JwsCid2025Error>
    for reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError
{
    fn from(error: Es256JwsCid2025Error) -> Self {
        if let Some(failure) =
            reallyme_ssi_proto::upstream_failure::StackErrorSource::upstream_failure(&error)
        {
            return failure.into();
        }
        reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason::from(error).into()
    }
}
