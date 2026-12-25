// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use identity_presentation_delivery_core::DeliveryError;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;

include!("generated/error_domain_api.rs");

impl From<WebDeliveryError> for IdentityCoreErrorReason {
    fn from(reason: WebDeliveryError) -> Self {
        match reason {
            WebDeliveryError::Upstream(failure) => failure.context(),
            WebDeliveryError::Delivery(delivery_error) => delivery_error.into(),
            WebDeliveryError::InvalidUrl => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_WEB_DELIVERY_INVALID_URL
            }
            WebDeliveryError::Serialization => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_WEB_DELIVERY_SERIALIZATION
            }
            WebDeliveryError::SigningFailed => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_WEB_DELIVERY_SIGNING_FAILED
            }
            WebDeliveryError::UnsupportedPayload => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_WEB_DELIVERY_UNSUPPORTED_PAYLOAD
            }
            WebDeliveryError::InvalidPayload => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_WEB_DELIVERY_INVALID_PAYLOAD
            }
        }
    }
}

#[cfg(test)]
#[path = "error_proto_error_tests.rs"]
mod proto_error_tests;

impl reallyme_ssi_proto::upstream_failure::StackErrorSource for WebDeliveryError {
    fn upstream_failure(&self) -> Option<reallyme_ssi_proto::upstream_failure::UpstreamFailure> {
        match self {
            Self::Upstream(failure) => Some(*failure),
            Self::Delivery(..)
            | Self::InvalidUrl
            | Self::Serialization
            | Self::SigningFailed
            | Self::UnsupportedPayload
            | Self::InvalidPayload => None,
        }
    }
}

include!("generated/error_methods_api.rs");

impl WebDeliveryError {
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

impl From<WebDeliveryError>
    for reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError
{
    fn from(error: WebDeliveryError) -> Self {
        if let Some(failure) =
            reallyme_ssi_proto::upstream_failure::StackErrorSource::upstream_failure(&error)
        {
            return failure.into();
        }
        reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason::from(error).into()
    }
}
