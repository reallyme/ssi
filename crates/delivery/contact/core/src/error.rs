// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

/// Errors returned by contact message construction and frame reassembly.
#[derive(Debug, Error)]
pub enum ContactDeliveryError {
    /// Component-owned reason retained with the contact interpretation.
    #[error("upstream component failure")]
    Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure),

    /// Required input is absent, malformed, inconsistent, or out of bounds.
    #[error("invalid input")]
    InvalidInput,

    /// CBOR encoding or decoding failed.
    #[error("serialization error")]
    Serialization,

    /// The complete message exceeds the configured message ceiling.
    #[error("message too large")]
    MessageTooLarge,

    /// A single frame exceeds the configured frame ceiling.
    #[error("frame too large")]
    FrameTooLarge,

    /// The message would require more frames than the configured ceiling.
    #[error("too many frames")]
    TooManyFrames,
}

impl From<ContactDeliveryError> for IdentityCoreErrorReason {
    fn from(reason: ContactDeliveryError) -> Self {
        match reason {
            ContactDeliveryError::Upstream(failure) => failure.context(),
            ContactDeliveryError::InvalidInput => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_CONTACT_DELIVERY_INVALID_INPUT
            }
            ContactDeliveryError::Serialization => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_CONTACT_DELIVERY_SERIALIZATION
            }
            ContactDeliveryError::MessageTooLarge => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_CONTACT_DELIVERY_MESSAGE_TOO_LARGE
            }
            ContactDeliveryError::FrameTooLarge => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_CONTACT_DELIVERY_FRAME_TOO_LARGE
            }
            ContactDeliveryError::TooManyFrames => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_CONTACT_DELIVERY_TOO_MANY_FRAMES
            }
        }
    }
}

impl ContactDeliveryError {
    pub(crate) fn from_codec(error: reallyme_codec::cbor::general::CborError) -> Self {
        Self::from_codec_with_context(error, Self::Serialization)
    }
    pub(crate) fn from_codec_with_context(
        error: reallyme_codec::cbor::general::CborError,
        context: Self,
    ) -> Self {
        Self::Upstream(
            reallyme_ssi_proto::upstream_failure::UpstreamFailure::codec_general_cbor(
                error.reason(),
                context.into(),
            ),
        )
    }
}
impl reallyme_ssi_proto::upstream_failure::StackErrorSource for ContactDeliveryError {
    fn upstream_failure(&self) -> Option<reallyme_ssi_proto::upstream_failure::UpstreamFailure> {
        match self {
            Self::Upstream(failure) => Some(*failure),
            Self::InvalidInput
            | Self::Serialization
            | Self::MessageTooLarge
            | Self::FrameTooLarge
            | Self::TooManyFrames => None,
        }
    }
}
impl From<ContactDeliveryError>
    for reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError
{
    fn from(error: ContactDeliveryError) -> Self {
        match error {
            ContactDeliveryError::Upstream(failure) => failure.into(),
            local => IdentityCoreErrorReason::from(local).into(),
        }
    }
}

#[cfg(test)]
#[path = "error_proto_error_tests.rs"]
mod proto_error_tests;
