// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{IdentityCoreErrorReason, PolicyProjectionError};

#[test]
fn record_failures_keep_their_boundary_reason() {
    assert_eq!(
        IdentityCoreErrorReason::from(PolicyProjectionError::InvalidRecord),
        IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_INVALID_INPUT
    );
    assert_eq!(
        IdentityCoreErrorReason::from(PolicyProjectionError::InvalidLabel),
        IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_INVALID_INPUT
    );
    assert_eq!(
        IdentityCoreErrorReason::from(PolicyProjectionError::InvalidOperand),
        IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_INVALID_INPUT
    );
    assert_eq!(
        IdentityCoreErrorReason::from(PolicyProjectionError::ResourceLimit),
        IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_RESOURCE_LIMIT_EXCEEDED
    );
}
