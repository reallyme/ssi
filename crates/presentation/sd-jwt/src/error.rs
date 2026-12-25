// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;

include!("generated/error_models_api.rs");

impl From<SdJwtVpError> for IdentityCoreErrorReason {
    fn from(error: SdJwtVpError) -> Self {
        match error {
            SdJwtVpError::Upstream(failure) => failure.context(),
            SdJwtVpError::InvalidBundle => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_INVALID_ENVELOPE
            }
            SdJwtVpError::ClaimNotFound => Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_UNKNOWN_CLAIM,
            SdJwtVpError::InvalidDisclosure => {
                Self::IDENTITY_CORE_ERROR_REASON_SD_JWT_INVALID_DISCLOSURE
            }
            SdJwtVpError::Serialization => Self::IDENTITY_CORE_ERROR_REASON_SERIALIZATION_FAILED,
            SdJwtVpError::Crypto => Self::IDENTITY_CORE_ERROR_REASON_INVALID_SIGNATURE,
            SdJwtVpError::ResourceLimit => Self::IDENTITY_CORE_ERROR_REASON_RESOURCE_LIMIT_EXCEEDED,
            SdJwtVpError::MissingKeyBinding => {
                Self::IDENTITY_CORE_ERROR_REASON_SD_JWT_HOLDER_BINDING_FAILED
            }
            SdJwtVpError::EnvelopeBindingMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_INVALID_ENVELOPE
            }
            SdJwtVpError::DisclosureSetMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_SD_JWT_HOLDER_BINDING_FAILED
            }
        }
    }
}

impl reallyme_ssi_proto::upstream_failure::StackErrorSource for SdJwtVpError {
    fn upstream_failure(&self) -> Option<reallyme_ssi_proto::upstream_failure::UpstreamFailure> {
        match self {
            Self::Upstream(failure) => Some(*failure),
            Self::InvalidBundle
            | Self::ClaimNotFound
            | Self::InvalidDisclosure
            | Self::Serialization
            | Self::Crypto
            | Self::ResourceLimit
            | Self::MissingKeyBinding
            | Self::EnvelopeBindingMismatch
            | Self::DisclosureSetMismatch => None,
        }
    }
}

include!("generated/error_methods_api.rs");

impl SdJwtVpError {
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

impl From<SdJwtVpError>
    for reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError
{
    fn from(error: SdJwtVpError) -> Self {
        if let Some(failure) =
            reallyme_ssi_proto::upstream_failure::StackErrorSource::upstream_failure(&error)
        {
            return failure.into();
        }
        reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason::from(error).into()
    }
}
