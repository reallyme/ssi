// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{reserve_commitment_items, ClaimsError, ClaimsInvalidReason};

#[test]
fn commitment_capacity_is_fallible_before_writing_any_material() {
    assert_eq!(reserve_commitment_items::<u8>(0), Ok(Vec::new()));
    assert_eq!(
        reserve_commitment_items::<u8>(usize::MAX),
        Err(ClaimsError::InvalidInput(
            ClaimsInvalidReason::ClaimValueLimitExceeded
        ))
    );
}
