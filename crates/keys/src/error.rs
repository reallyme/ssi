// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;

/// Typed failures for key-set operations.
///
/// These variants intentionally carry no dynamic strings or raw bytes. Key
/// identifiers, public keys, private key bytes, and encoded private keys may be
/// sensitive in logs, crash reports, or FFI mappings, so callers get stable
/// machine-readable reasons without accidental data disclosure.
#[derive(Debug, Clone, Copy, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum KeySetError {
    /// Component-owned failure with an explicit SSI interpretation.
    #[error("upstream component failure")]
    Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure),

    /// Verification method identifier was empty, oversized, or log-unsafe.
    #[error("invalid verification method id")]
    InvalidVerificationMethodId,

    /// Private key bytes were empty or exceeded the configured key-size bound.
    #[error("invalid private key material")]
    InvalidPrivateKeyMaterial,

    /// Exported private key material was not valid base64.
    #[error("invalid private key encoding")]
    InvalidPrivateKeyEncoding,

    /// Public key was not a valid multibase-encoded multikey.
    #[error("invalid public key multibase")]
    InvalidPublicKeyMultibase,

    /// Private key material did not derive the supplied public Multikey.
    #[error("private and public key material do not match")]
    KeyPairMismatch,

    /// The public Multikey algorithm cannot be paired with private material here.
    #[error("unsupported key pair algorithm")]
    UnsupportedKeyPairAlgorithm,

    /// The binary key-set payload is malformed, noncanonical, or outside the portable profile.
    #[error("invalid portable key-set encoding")]
    InvalidPortableKeySetEncoding,

    /// A bounded key-set export could not be serialized.
    #[error("key set serialization failed")]
    SerializationFailed,

    /// Requested private key is not present in the key set.
    #[error("missing private key")]
    MissingPrivateKey,

    /// Requested public key is not present in the key set.
    #[error("missing public key")]
    MissingPublicKey,
}

impl From<KeySetError> for IdentityCoreErrorReason {
    fn from(error: KeySetError) -> Self {
        match error {
            KeySetError::Upstream(failure) => failure.context(),
            KeySetError::InvalidVerificationMethodId
            | KeySetError::InvalidPublicKeyMultibase
            | KeySetError::MissingPublicKey => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_VERIFICATION_METHOD
            }
            KeySetError::InvalidPrivateKeyMaterial
            | KeySetError::InvalidPrivateKeyEncoding
            | KeySetError::KeyPairMismatch
            | KeySetError::UnsupportedKeyPairAlgorithm
            | KeySetError::InvalidPortableKeySetEncoding
            | KeySetError::SerializationFailed
            | KeySetError::MissingPrivateKey => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_PRIVATE_KEY_MATERIAL
            }
        }
    }
}

impl reallyme_ssi_proto::upstream_failure::StackErrorSource for KeySetError {
    fn upstream_failure(&self) -> Option<reallyme_ssi_proto::upstream_failure::UpstreamFailure> {
        match self {
            Self::Upstream(failure) => Some(*failure),
            Self::InvalidVerificationMethodId
            | Self::InvalidPrivateKeyMaterial
            | Self::InvalidPrivateKeyEncoding
            | Self::InvalidPublicKeyMultibase
            | Self::KeyPairMismatch
            | Self::UnsupportedKeyPairAlgorithm
            | Self::InvalidPortableKeySetEncoding
            | Self::SerializationFailed
            | Self::MissingPrivateKey
            | Self::MissingPublicKey => None,
        }
    }
}

impl KeySetError {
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

impl From<KeySetError>
    for reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError
{
    fn from(error: KeySetError) -> Self {
        if let Some(failure) =
            reallyme_ssi_proto::upstream_failure::StackErrorSource::upstream_failure(&error)
        {
            return failure.into();
        }
        reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason::from(error).into()
    }
}
