// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

include!("generated/error_models_api.rs");

impl From<DeliveryError> for IdentityCoreErrorReason {
    fn from(reason: DeliveryError) -> Self {
        match reason {
            DeliveryError::InvalidPayload => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_DELIVERY_INVALID_PAYLOAD
            }
            DeliveryError::UnsupportedTarget => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_DELIVERY_UNSUPPORTED_TARGET
            }
            DeliveryError::InvalidIntent => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_DELIVERY_INVALID_INTENT
            }
            DeliveryError::PayloadTooLarge => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_DELIVERY_PAYLOAD_TOO_LARGE
            }
            DeliveryError::Expired => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_DELIVERY_EXPIRED
            }
        }
    }
}

#[cfg(test)]
#[path = "error_proto_error_tests.rs"]
mod proto_error_tests;
