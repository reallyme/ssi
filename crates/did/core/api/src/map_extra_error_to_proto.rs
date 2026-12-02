// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

use crate::{DidApiError, DidDereferenceError, DidParseError};

impl From<DidParseError> for IdentityCoreErrorReason {
    fn from(error: DidParseError) -> Self {
        DidApiError::from(error).into()
    }
}
impl From<DidDereferenceError> for IdentityCoreErrorReason {
    fn from(error: DidDereferenceError) -> Self {
        DidApiError::from(error).into()
    }
}
