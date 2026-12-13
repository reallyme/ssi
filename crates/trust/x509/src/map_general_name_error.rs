// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::GeneralNameSyntaxError;

use reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

impl From<GeneralNameSyntaxError> for IdentityCoreErrorReason {
    fn from(error: GeneralNameSyntaxError) -> Self {
        error.reason().into()
    }
}

impl From<GeneralNameSyntaxError> for IdentityStackError {
    fn from(error: GeneralNameSyntaxError) -> Self {
        IdentityCoreErrorReason::from(error).into()
    }
}
