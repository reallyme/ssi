// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{IdentityCoreErrorReason, RevocationRecordError};

#[test]
fn record_failures_keep_their_boundary_reason() {
    assert_eq!(
        IdentityCoreErrorReason::from(RevocationRecordError::InvalidRecord),
        IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_INVALID_EVIDENCE
    );
    assert_eq!(
        IdentityCoreErrorReason::from(RevocationRecordError::InvalidLabel),
        IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_INVALID_INPUT
    );
    assert_eq!(
        IdentityCoreErrorReason::from(RevocationRecordError::MissingOcspPolicy),
        IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_INVALID_INPUT
    );
}
