// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! IdentityStackError adapters for identity-core-owned reason codes.
//!
//! Buffa can retain unknown signed enum values in memory, while the shared
//! stack envelope uses an unsigned wire field. Unknown non-negative values
//! remain intact for forward compatibility. Negative values map to the stable
//! unspecified code and must be handled as an unknown, fail-closed reason.

use crate::generated::proto::reallyme::identity::common::v1::{
    IdentityStackError, IdentityStackErrorDomain,
};
use buffa::EnumValue;

use crate::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

include!("generated/stack_error_symbols_api.rs");

include!("generated/stack_error_operations_api.rs");

fn identity_core_stack_error_impl(reason: IdentityCoreErrorReason) -> IdentityStackError {
    identity_core_stack_error_with_correlation_id(reason, String::new())
}

include!("generated/stack_error_methods_api.rs");

fn identity_core_stack_error_with_correlation_id_impl(
    reason: IdentityCoreErrorReason,
    correlation_id: impl Into<String>,
) -> IdentityStackError {
    identity_core_stack_error_from_enum_value(EnumValue::from(reason), correlation_id)
}

fn identity_core_stack_error_from_enum_value_impl(
    reason: EnumValue<IdentityCoreErrorReason>,
    correlation_id: impl Into<String>,
) -> IdentityStackError {
    IdentityStackError {
        domain: EnumValue::from(IDENTITY_CORE_STACK_ERROR_DOMAIN),
        reason_code: reason_code_from_i32(reason.to_i32()),
        correlation_id: correlation_id.into(),
        ..IdentityStackError::default()
    }
}

/// Maps a Buffa enum value onto the unsigned wire reason code.
///
/// Non-negative values, including unknown future reasons, are preserved
/// exactly. Negative values cannot be represented in `reason_code` and are
/// mapped explicitly to `IDENTITY_CORE_ERROR_REASON_UNSPECIFIED`, which
/// receivers must treat as a fail-closed unknown reason.
pub(crate) fn reason_code_from_i32(value: i32) -> u32 {
    match u32::try_from(value) {
        Ok(code) => code,
        Err(_) => UNSPECIFIED_REASON_CODE,
    }
}

/// Wire value of `IDENTITY_CORE_ERROR_REASON_UNSPECIFIED`; proto3 reserves
/// zero for the unspecified member of every enum.
const UNSPECIFIED_REASON_CODE: u32 = 0;

impl From<IdentityCoreErrorReason> for IdentityStackError {
    fn from(reason: IdentityCoreErrorReason) -> Self {
        identity_core_stack_error(reason)
    }
}
