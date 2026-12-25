// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_codec::base64url::Base64UrlError;
use reallyme_crypto::core::CryptoError;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;

include!("generated/error_models_api.rs");

impl From<Base64UrlError> for SdJwtEnvelopeError {
    fn from(error: Base64UrlError) -> Self {
        Self::Upstream(identity_core_primitives::map_codec_error::base64url(
            error,
            Self::Base64Url.into(),
        ))
    }
}

impl From<CryptoError> for SdJwtEnvelopeError {
    fn from(error: CryptoError) -> Self {
        Self::Upstream(
            reallyme_ssi_proto::upstream_failure::UpstreamFailure::crypto(
                error.reason(),
                Self::Crypto.into(),
            ),
        )
    }
}

impl From<reallyme_jose::jwt::JwtError> for SdJwtEnvelopeError {
    fn from(error: reallyme_jose::jwt::JwtError) -> Self {
        Self::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
            error.reason(),
            Self::Jwt.into(),
        ))
    }
}

impl From<SdJwtEnvelopeError> for IdentityCoreErrorReason {
    fn from(error: SdJwtEnvelopeError) -> Self {
        match error {
            SdJwtEnvelopeError::Upstream(failure) => failure.context(),
            SdJwtEnvelopeError::InvalidCompactSerialization => {
                Self::IDENTITY_CORE_ERROR_REASON_SD_JWT_MALFORMED_COMPACT
            }
            SdJwtEnvelopeError::InvalidJsonSerialization => {
                Self::IDENTITY_CORE_ERROR_REASON_SD_JWT_INVALID_JSON_SERIALIZATION
            }
            SdJwtEnvelopeError::InvalidIssuerJwt => {
                Self::IDENTITY_CORE_ERROR_REASON_SD_JWT_INVALID_ISSUER_JWT
            }
            SdJwtEnvelopeError::InvalidKeyBindingJwt => {
                Self::IDENTITY_CORE_ERROR_REASON_SD_JWT_INVALID_KEY_BINDING_JWT
            }
            SdJwtEnvelopeError::InvalidDisclosureEncoding => {
                Self::IDENTITY_CORE_ERROR_REASON_SD_JWT_INVALID_DISCLOSURE_ENCODING
            }
            SdJwtEnvelopeError::TooManyDisclosures => {
                Self::IDENTITY_CORE_ERROR_REASON_SD_JWT_TOO_MANY_DISCLOSURES
            }
            SdJwtEnvelopeError::DisclosureTooLarge => {
                Self::IDENTITY_CORE_ERROR_REASON_SD_JWT_DISCLOSURE_TOO_LARGE
            }
            SdJwtEnvelopeError::InputTooLarge => {
                Self::IDENTITY_CORE_ERROR_REASON_SD_JWT_MALFORMED_COMPACT
            }
            SdJwtEnvelopeError::TooManySignatures => {
                Self::IDENTITY_CORE_ERROR_REASON_SD_JWT_INVALID_JSON_SERIALIZATION
            }
            SdJwtEnvelopeError::InvalidDisclosureFormat => {
                Self::IDENTITY_CORE_ERROR_REASON_SD_JWT_INVALID_DISCLOSURE_FORMAT
            }
            SdJwtEnvelopeError::InvalidDisclosureClaimName => {
                Self::IDENTITY_CORE_ERROR_REASON_SD_JWT_INVALID_DISCLOSURE_CLAIM_NAME
            }
            SdJwtEnvelopeError::InvalidIssuanceInput => {
                Self::IDENTITY_CORE_ERROR_REASON_SD_JWT_INVALID_ISSUANCE_INPUT
            }
            SdJwtEnvelopeError::UnsupportedHashAlgorithm => {
                Self::IDENTITY_CORE_ERROR_REASON_SD_JWT_UNSUPPORTED_HASH_ALGORITHM
            }
            SdJwtEnvelopeError::InvalidHashAlgorithmClaim => {
                Self::IDENTITY_CORE_ERROR_REASON_SD_JWT_INVALID_HASH_ALGORITHM_CLAIM
            }
            SdJwtEnvelopeError::PayloadNotObject => {
                Self::IDENTITY_CORE_ERROR_REASON_SD_JWT_PAYLOAD_NOT_OBJECT
            }
            SdJwtEnvelopeError::InvalidReservedClaimPlacement => {
                Self::IDENTITY_CORE_ERROR_REASON_SD_JWT_INVALID_RESERVED_CLAIM_PLACEMENT
            }
            SdJwtEnvelopeError::InvalidDigestPlaceholder => {
                Self::IDENTITY_CORE_ERROR_REASON_SD_JWT_INVALID_DIGEST_PLACEHOLDER
            }
            SdJwtEnvelopeError::DuplicateDigest => {
                Self::IDENTITY_CORE_ERROR_REASON_SD_JWT_DUPLICATE_DIGEST
            }
            SdJwtEnvelopeError::DuplicateDisclosure => {
                Self::IDENTITY_CORE_ERROR_REASON_SD_JWT_DUPLICATE_DISCLOSURE
            }
            SdJwtEnvelopeError::UnmatchedDisclosure => {
                Self::IDENTITY_CORE_ERROR_REASON_SD_JWT_UNMATCHED_DISCLOSURE
            }
            SdJwtEnvelopeError::RequestedPathNotFound => {
                Self::IDENTITY_CORE_ERROR_REASON_SD_JWT_UNMATCHED_DISCLOSURE
            }
            SdJwtEnvelopeError::RequestedScopeExceeded => {
                Self::IDENTITY_CORE_ERROR_REASON_SD_JWT_INVALID_ISSUANCE_INPUT
            }
            SdJwtEnvelopeError::ConflictingDisclosureClaim => {
                Self::IDENTITY_CORE_ERROR_REASON_SD_JWT_CONFLICTING_DISCLOSURE_CLAIM
            }
            SdJwtEnvelopeError::ProcessingDepthExceeded => {
                Self::IDENTITY_CORE_ERROR_REASON_SD_JWT_PROCESSING_DEPTH_EXCEEDED
            }
            SdJwtEnvelopeError::ProcessingNodeLimitExceeded => {
                Self::IDENTITY_CORE_ERROR_REASON_SD_JWT_PROCESSING_NODE_LIMIT_EXCEEDED
            }
            SdJwtEnvelopeError::Serialization => {
                Self::IDENTITY_CORE_ERROR_REASON_SD_JWT_SERIALIZATION
            }
            SdJwtEnvelopeError::Base64Url => Self::IDENTITY_CORE_ERROR_REASON_SD_JWT_BASE64URL,
            SdJwtEnvelopeError::Crypto => Self::IDENTITY_CORE_ERROR_REASON_SD_JWT_CRYPTO,
            SdJwtEnvelopeError::Jwt => Self::IDENTITY_CORE_ERROR_REASON_SD_JWT_JWT,
            SdJwtEnvelopeError::InvalidReceiptPolicy => {
                Self::IDENTITY_CORE_ERROR_REASON_INVALID_INPUT
            }
            SdJwtEnvelopeError::ReceiptClaimMismatch
            | SdJwtEnvelopeError::InvalidReceiptTemporalClaim
            | SdJwtEnvelopeError::ReceiptExpired => {
                Self::IDENTITY_CORE_ERROR_REASON_SD_JWT_INVALID_ISSUER_JWT
            }
            SdJwtEnvelopeError::MissingReceiptHolderBinding
            | SdJwtEnvelopeError::InvalidReceiptHolderBinding
            | SdJwtEnvelopeError::ReceiptHolderBindingMismatch
            | SdJwtEnvelopeError::UnexpectedReceiptKeyBindingJwt => {
                Self::IDENTITY_CORE_ERROR_REASON_SD_JWT_HOLDER_BINDING_FAILED
            }
            SdJwtEnvelopeError::InvalidVerificationPolicy => {
                Self::IDENTITY_CORE_ERROR_REASON_INVALID_INPUT
            }
            SdJwtEnvelopeError::InvalidTemporalClaim
            | SdJwtEnvelopeError::CredentialExpired
            | SdJwtEnvelopeError::CredentialNotYetValid => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_INVALID_VALIDITY_WINDOW
            }
            SdJwtEnvelopeError::NonSelectivelyDisclosableClaim => {
                Self::IDENTITY_CORE_ERROR_REASON_SD_JWT_INVALID_DISCLOSURE_CLAIM_NAME
            }
            SdJwtEnvelopeError::DisclosurePathNotFound => {
                Self::IDENTITY_CORE_ERROR_REASON_SD_JWT_INVALID_DISCLOSURE_CLAIM_NAME
            }
            SdJwtEnvelopeError::CredentialStatusNotVerified => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_CHECK_FAILED
            }
        }
    }
}

#[cfg(test)]
#[path = "error_proto_error_tests.rs"]
mod proto_error_tests;

impl reallyme_ssi_proto::upstream_failure::StackErrorSource for SdJwtEnvelopeError {
    fn upstream_failure(&self) -> Option<reallyme_ssi_proto::upstream_failure::UpstreamFailure> {
        match self {
            Self::Upstream(failure) => Some(*failure),
            Self::InvalidCompactSerialization
            | Self::InvalidJsonSerialization
            | Self::InvalidIssuerJwt
            | Self::InvalidKeyBindingJwt
            | Self::InvalidDisclosureEncoding
            | Self::TooManyDisclosures
            | Self::DisclosureTooLarge
            | Self::InputTooLarge
            | Self::TooManySignatures
            | Self::InvalidDisclosureFormat
            | Self::InvalidDisclosureClaimName
            | Self::InvalidIssuanceInput
            | Self::UnsupportedHashAlgorithm
            | Self::InvalidHashAlgorithmClaim
            | Self::PayloadNotObject
            | Self::InvalidReservedClaimPlacement
            | Self::InvalidDigestPlaceholder
            | Self::DuplicateDigest
            | Self::DuplicateDisclosure
            | Self::UnmatchedDisclosure
            | Self::RequestedPathNotFound
            | Self::ConflictingDisclosureClaim
            | Self::ProcessingDepthExceeded
            | Self::ProcessingNodeLimitExceeded
            | Self::Serialization
            | Self::Base64Url
            | Self::Crypto
            | Self::Jwt
            | Self::InvalidReceiptPolicy
            | Self::ReceiptClaimMismatch
            | Self::InvalidReceiptTemporalClaim
            | Self::ReceiptExpired
            | Self::MissingReceiptHolderBinding
            | Self::InvalidReceiptHolderBinding
            | Self::ReceiptHolderBindingMismatch
            | Self::UnexpectedReceiptKeyBindingJwt
            | Self::InvalidVerificationPolicy
            | Self::InvalidTemporalClaim
            | Self::CredentialExpired
            | Self::CredentialNotYetValid
            | Self::NonSelectivelyDisclosableClaim
            | Self::DisclosurePathNotFound
            | Self::CredentialStatusNotVerified
            | Self::RequestedScopeExceeded => None,
        }
    }
}

include!("generated/error_methods_api.rs");

impl SdJwtEnvelopeError {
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

impl From<SdJwtEnvelopeError>
    for reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError
{
    fn from(error: SdJwtEnvelopeError) -> Self {
        if let Some(failure) =
            reallyme_ssi_proto::upstream_failure::StackErrorSource::upstream_failure(&error)
        {
            return failure.into();
        }
        reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason::from(error).into()
    }
}
