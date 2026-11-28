// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::validate_json::{JsonBoundaryError, JsonBoundaryErrorReason};

use reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

impl From<JsonBoundaryErrorReason> for IdentityCoreErrorReason {
    fn from(error: JsonBoundaryErrorReason) -> Self {
        match error {
            JsonBoundaryErrorReason::InvalidDocument => {
                Self::IDENTITY_CORE_ERROR_REASON_JSON_BOUNDARY_INVALID_DOCUMENT
            }
        }
    }
}

impl From<JsonBoundaryError> for IdentityCoreErrorReason {
    fn from(error: JsonBoundaryError) -> Self {
        error.reason.into()
    }
}

impl From<JsonBoundaryError> for IdentityStackError {
    fn from(error: JsonBoundaryError) -> Self {
        IdentityCoreErrorReason::from(error).into()
    }
}

impl From<JsonBoundaryErrorReason> for IdentityStackError {
    fn from(error: JsonBoundaryErrorReason) -> Self {
        IdentityCoreErrorReason::from(error).into()
    }
}
