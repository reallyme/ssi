// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

use crate::claims::{AuthenticatedClaimMapError, AuthenticatedClaimMapErrorReason as Reason};

impl From<AuthenticatedClaimMapError> for IdentityCoreErrorReason {
    fn from(error: AuthenticatedClaimMapError) -> Self {
        match error.0 {
            Reason::EmptyMap | Reason::MissingValue => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_INVALID_CLAIM
            }
            Reason::InvalidPath => Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_INVALID_CLAIM_PATH,
            Reason::InvalidValue => Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_VALUE_TYPE_MISMATCH,
            Reason::ResourceLimit => Self::IDENTITY_CORE_ERROR_REASON_CLAIMS_VALUE_LIMIT_EXCEEDED,
        }
    }
}

impl From<AuthenticatedClaimMapError> for IdentityStackError {
    fn from(error: AuthenticatedClaimMapError) -> Self {
        IdentityCoreErrorReason::from(error).into()
    }
}
