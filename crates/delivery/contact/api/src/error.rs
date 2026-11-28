// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

use identity_presentation_delivery_contact_core::ContactDeliveryError;
use identity_presentation_delivery_contact_validator::ContactValidationError;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

/// Errors returned by the contact delivery API facade.
#[derive(Debug, Error)]
pub enum ContactApiError {
    /// Shared component provenance with the contact boundary interpretation.
    #[error("upstream component failure")]
    Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure),

    /// Required input is absent, malformed, inconsistent, or out of bounds.
    #[error("invalid input")]
    InvalidInput,

    /// CBOR encoding or decoding failed.
    #[error("serialization error")]
    Serialization,

    /// The contact message has expired.
    #[error("expired")]
    Expired,

    /// The message was not bound to the expected session transcript.
    #[error("session transcript mismatch")]
    SessionTranscriptMismatch,
}

impl From<ContactDeliveryError> for ContactApiError {
    fn from(e: ContactDeliveryError) -> Self {
        match e {
            ContactDeliveryError::Upstream(failure) => {
                let context = match failure.context() {
                    IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_CONTACT_DELIVERY_INVALID_INPUT
                    | IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_CONTACT_DELIVERY_MESSAGE_TOO_LARGE
                    | IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_CONTACT_DELIVERY_FRAME_TOO_LARGE
                    | IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_CONTACT_DELIVERY_TOO_MANY_FRAMES => Self::InvalidInput,
                    _ => Self::Serialization,
                };
                Self::Upstream(failure.with_context(context.into()))
            }
            ContactDeliveryError::InvalidInput => ContactApiError::InvalidInput,
            ContactDeliveryError::Serialization => ContactApiError::Serialization,
            ContactDeliveryError::MessageTooLarge => ContactApiError::InvalidInput,
            ContactDeliveryError::FrameTooLarge => ContactApiError::InvalidInput,
            ContactDeliveryError::TooManyFrames => ContactApiError::InvalidInput,
        }
    }
}

impl From<ContactValidationError> for ContactApiError {
    fn from(e: ContactValidationError) -> Self {
        match e {
            ContactValidationError::Upstream(failure) => {
                let context = match failure.context() {
                    IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_CONTACT_VALIDATION_INVALID_INPUT => Self::InvalidInput,
                    IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_CONTACT_VALIDATION_EXPIRED => Self::Expired,
                    IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_CONTACT_VALIDATION_SESSION_TRANSCRIPT_MISMATCH => Self::SessionTranscriptMismatch,
                    _ => Self::Serialization,
                };
                Self::Upstream(failure.with_context(context.into()))
            }
            ContactValidationError::InvalidInput => ContactApiError::InvalidInput,
            ContactValidationError::Serialization => ContactApiError::Serialization,
            ContactValidationError::Expired => ContactApiError::Expired,
            ContactValidationError::SessionTranscriptMismatch => {
                ContactApiError::SessionTranscriptMismatch
            }
        }
    }
}

impl From<ContactApiError> for IdentityCoreErrorReason {
    fn from(reason: ContactApiError) -> Self {
        match reason {
            ContactApiError::Upstream(failure) => failure.context(),
            ContactApiError::InvalidInput => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_CONTACT_API_INVALID_INPUT
            }
            ContactApiError::Serialization => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_CONTACT_API_SERIALIZATION
            }
            ContactApiError::Expired => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_CONTACT_API_EXPIRED
            }
            ContactApiError::SessionTranscriptMismatch => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_CONTACT_API_SESSION_TRANSCRIPT_MISMATCH
            }
        }
    }
}

impl ContactApiError {
    pub(crate) fn from_component(
        source: impl reallyme_ssi_proto::upstream_failure::StackErrorSource,
        context: Self,
    ) -> Self {
        match source.upstream_failure() {
            Some(failure) => Self::Upstream(failure.with_context(context.into())),
            None => context,
        }
    }
}
impl reallyme_ssi_proto::upstream_failure::StackErrorSource for ContactApiError {
    fn upstream_failure(&self) -> Option<reallyme_ssi_proto::upstream_failure::UpstreamFailure> {
        match self {
            Self::Upstream(failure) => Some(*failure),
            Self::InvalidInput
            | Self::Serialization
            | Self::Expired
            | Self::SessionTranscriptMismatch => None,
        }
    }
}
impl From<ContactApiError>
    for reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError
{
    fn from(error: ContactApiError) -> Self {
        match error {
            ContactApiError::Upstream(failure) => failure.into(),
            local => IdentityCoreErrorReason::from(local).into(),
        }
    }
}

#[cfg(test)]
#[path = "error_proto_error_tests.rs"]
mod proto_error_tests;
