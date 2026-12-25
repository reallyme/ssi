// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

include!("generated/error_models_api.rs");

impl From<SiopDeliveryError> for IdentityCoreErrorReason {
    fn from(reason: SiopDeliveryError) -> Self {
        match reason {
            SiopDeliveryError::InvalidInput => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_SIOP_DELIVERY_INVALID_INPUT
            }
            SiopDeliveryError::Expired => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_SIOP_DELIVERY_EXPIRED
            }
        }
    }
}

#[cfg(test)]
#[path = "error_proto_error_tests.rs"]
mod proto_error_tests;
