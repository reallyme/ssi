// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

include!("generated/error_models_api.rs");

include!("generated/error_methods_api.rs");

impl RegistrationError {
    pub(crate) const fn from_reason(reason: RegistrationErrorReason) -> Self {
        Self::Invalid(reason)
    }

    const fn reason_impl(self) -> RegistrationErrorReason {
        match self {
            Self::Invalid(reason) | Self::Component { reason, .. } => reason,
        }
    }
}

#[cfg(any(feature = "native", feature = "wasm"))]
impl RegistrationError {
    pub(crate) fn from_cose(
        error: reallyme_cose::CoseError,
        reason: RegistrationErrorReason,
    ) -> Self {
        Self::Component {
            reason,
            failure: reallyme_ssi_proto::upstream_failure::UpstreamFailure::cose(
                error.reason(), reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_INVALID_ENCODING,
            ),
        }
    }
}
impl reallyme_ssi_proto::upstream_failure::StackErrorSource for RegistrationError {
    fn upstream_failure(&self) -> Option<reallyme_ssi_proto::upstream_failure::UpstreamFailure> {
        match self {
            Self::Invalid(_) => None,
            Self::Component { failure, .. } => Some(*failure),
        }
    }
}
