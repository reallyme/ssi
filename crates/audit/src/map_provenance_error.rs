// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::VerificationProvenanceError;

use reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

impl From<VerificationProvenanceError> for IdentityCoreErrorReason {
    fn from(error: VerificationProvenanceError) -> Self {
        match error {
            VerificationProvenanceError::Missing(_field) => {
                Self::IDENTITY_CORE_ERROR_REASON_VERIFICATION_PROVENANCE_MISSING
            }
            VerificationProvenanceError::TooLarge(_field) => {
                Self::IDENTITY_CORE_ERROR_REASON_VERIFICATION_PROVENANCE_TOO_LARGE
            }
            VerificationProvenanceError::InvalidCharacters(_field) => {
                Self::IDENTITY_CORE_ERROR_REASON_VERIFICATION_PROVENANCE_INVALID_CHARACTERS
            }
            VerificationProvenanceError::InvalidTimeOrder => {
                Self::IDENTITY_CORE_ERROR_REASON_VERIFICATION_PROVENANCE_INVALID_TIME_ORDER
            }
        }
    }
}

impl From<VerificationProvenanceError> for IdentityStackError {
    fn from(error: VerificationProvenanceError) -> Self {
        IdentityCoreErrorReason::from(error).into()
    }
}
