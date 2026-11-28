// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::TrustApiError;

use reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

impl From<TrustApiError> for IdentityCoreErrorReason {
    fn from(error: TrustApiError) -> Self {
        match error {
            TrustApiError::InvalidCertificate => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_FACADE_INVALID_CERTIFICATE
            }
            TrustApiError::InputLimit => Self::IDENTITY_CORE_ERROR_REASON_TRUST_FACADE_INPUT_LIMIT,
            TrustApiError::UnsupportedDecision => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_FACADE_UNSUPPORTED_DECISION
            }
            TrustApiError::Core(reason) => reason.into(),
        }
    }
}

impl From<TrustApiError> for IdentityStackError {
    fn from(error: TrustApiError) -> Self {
        IdentityCoreErrorReason::from(error).into()
    }
}
