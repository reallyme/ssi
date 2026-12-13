// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

use crate::{CompactJwsVerificationError, CompactJwsVerificationErrorReason, JadesErrorReason};
use reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError;
use reallyme_ssi_proto::upstream_failure::StackErrorSource;

impl From<CompactJwsVerificationError> for IdentityCoreErrorReason {
    fn from(error: CompactJwsVerificationError) -> Self {
        let reason = match error.reason() {
            CompactJwsVerificationErrorReason::UnsupportedAlgorithm => {
                JadesErrorReason::UnsupportedSignatureAlgorithm
            }
            CompactJwsVerificationErrorReason::InvalidInput
            | CompactJwsVerificationErrorReason::InvalidSignature
            | CompactJwsVerificationErrorReason::BackendFailure => {
                JadesErrorReason::InvalidSignature
            }
        };
        reason.into()
    }
}
impl From<CompactJwsVerificationError> for IdentityStackError {
    fn from(error: CompactJwsVerificationError) -> Self {
        match error.upstream_failure() {
            Some(upstream) => upstream.into(),
            None => IdentityCoreErrorReason::from(error).into(),
        }
    }
}
