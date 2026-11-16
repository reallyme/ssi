// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reject decimal precision loss at the original JSON byte boundary.

use reallyme_credential_claims::{claim_value_from_json_slice, ClaimsError, ClaimsInvalidReason};

#[test]
fn reject_precision_lost_before_binary64_normalization() {
    for input in [
        b"1.0000000000000001".as_slice(),
        b"0.10000000000000001",
        b"1.0000000000000001e0",
        b"[1.0000000000000001]",
        br#"{"value":1.0000000000000001}"#,
    ] {
        assert_eq!(
            claim_value_from_json_slice(input).err(),
            Some(ClaimsError::InvalidInput(
                ClaimsInvalidReason::InvalidDecimal
            ))
        );
    }
}

#[test]
fn retain_exact_equivalent_decimal_spellings() {
    for input in [b"1.0".as_slice(), b"1.0000000000000000", b"1e0"] {
        assert_eq!(
            claim_value_from_json_slice(input),
            claim_value_from_json_slice(b"1.0")
        );
    }
}
