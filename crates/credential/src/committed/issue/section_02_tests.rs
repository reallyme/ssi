// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::jcs_utf8_bytes;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;
use crate::committed::error::VcError;

#[test]
fn claim_values_use_rfc8785_number_and_utf16_key_ordering() {
    let value = serde_json::json!({
        "\u{1f600}": 333_333_333.333_333_3,
        "\u{fffd}": true
    });

    let canonical = jcs_utf8_bytes(&value);
    assert!(canonical.is_ok());
    if let Ok(canonical) = canonical {
        assert_eq!(
            canonical,
            "{\"😀\":333333333.3333333,\"�\":true}".as_bytes()
        );
    }
}

#[test]
fn claim_integer_outside_jcs_safe_range_has_a_typed_failure() {
    let value = serde_json::json!(9_007_199_254_740_992_u64);

    assert_eq!((jcs_utf8_bytes(&value)).err().map(IdentityReason::from), Some(IdentityReason::from(VcError::ClaimValueNotCanonical)));
}
