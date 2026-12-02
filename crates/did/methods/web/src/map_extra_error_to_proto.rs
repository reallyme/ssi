// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

use crate::{
    DidWebError, DidWebHostingError, DidWebJsonLdError, DidWebJsonLdErrorReason,
    DidWebTransportError,
};

impl From<DidWebTransportError> for IdentityCoreErrorReason {
    fn from(error: DidWebTransportError) -> Self {
        DidWebError::from(error).into()
    }
}
impl From<DidWebHostingError> for IdentityCoreErrorReason {
    fn from(error: DidWebHostingError) -> Self {
        DidWebError::from(error).into()
    }
}
impl From<DidWebJsonLdError> for IdentityCoreErrorReason {
    fn from(error: DidWebJsonLdError) -> Self {
        match error.reason {
            DidWebJsonLdErrorReason::InvalidDocument => {
                crate::DidWebErrorReason::InvalidDocument.into()
            }
        }
    }
}
