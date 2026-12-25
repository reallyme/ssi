// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;

include!("generated/error_models_api.rs");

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

include!("generated/error_methods_api.rs");

impl KeySetError {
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
