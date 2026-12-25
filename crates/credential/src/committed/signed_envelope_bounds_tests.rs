// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{validate_nonempty_bounded_length, VcError};

#[test]
fn signed_envelope_lengths_include_the_maximum_and_exclude_empty_or_oversized_values() {
    const MAXIMUM: usize = 8;
    assert!(matches!(
        validate_nonempty_bounded_length(&[], MAXIMUM),
        Err(VcError::InvalidCredential)
    ));
    let bytes = [1; MAXIMUM];
    for length in 1..=MAXIMUM {
        assert!(bytes
            .get(..length)
            .is_some_and(|value| validate_nonempty_bounded_length(value, MAXIMUM).is_ok()));
    }
    assert!(matches!(
        validate_nonempty_bounded_length(&[1; MAXIMUM + 1], MAXIMUM),
        Err(VcError::InvalidCredential)
    ));
    assert!(matches!(
        validate_nonempty_bounded_length(&[1], 0),
        Err(VcError::InvalidCredential)
    ));
}
