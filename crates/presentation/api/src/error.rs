// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_disclosure_policy::VpPolicyError;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;

include!("generated/error_models_api.rs");

impl From<&VpApiError> for IdentityCoreErrorReason {
    fn from(error: &VpApiError) -> Self {
        match error {
            VpApiError::PolicyRejected(_) => {
                Self::IDENTITY_CORE_ERROR_REASON_PRESENTATION_POLICY_NOT_SATISFIED
            }
            VpApiError::InvalidCommand(PresentationCommandReason::InvalidBinding)
            | VpApiError::InvalidCommand(PresentationCommandReason::Expired) => {
                Self::IDENTITY_CORE_ERROR_REASON_PRESENTATION_BINDING_FAILED
            }
            VpApiError::InvalidCommand(PresentationCommandReason::MissingField)
            | VpApiError::InvalidCommand(PresentationCommandReason::InvalidPresentation)
            | VpApiError::InvalidCommand(PresentationCommandReason::InvalidDisclosure) => {
                Self::IDENTITY_CORE_ERROR_REASON_PRESENTATION_INVALID_RESPONSE
            }
        }
    }
}
