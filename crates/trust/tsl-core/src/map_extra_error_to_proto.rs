// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

use crate::TslObjectIdentifierError;

impl From<TslObjectIdentifierError> for IdentityCoreErrorReason {
    fn from(error: TslObjectIdentifierError) -> Self {
        match error {
            TslObjectIdentifierError::InvalidSyntax => {
                Self::IDENTITY_CORE_ERROR_REASON_TSL_OBJECT_IDENTIFIER_INVALID_SYNTAX
            }
        }
    }
}
