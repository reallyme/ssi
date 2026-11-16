// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Legacy disclosure JSON compatibility and numeric range checks.

use identity_presentation_vp_sd_jwt::DisclosureItem;

#[test]
fn preserves_legacy_order_and_array_encoding() -> Result<(), serde_json::Error> {
    let expected =
        r#"{"claim_path":"/claims/age","value":[0,255],"salt":[],"merkle_path":[[],[1,254]]}"#;
    let item: DisclosureItem = serde_json::from_str(expected)?;
    assert_eq!(item.claim_path, "/claims/age");
    assert_eq!(item.value, [0, 255]);
    assert!(item.salt.is_empty());
    assert_eq!(item.merkle_path, [vec![], vec![1, 254]]);
    assert_eq!(serde_json::to_string(&item)?, expected);
    Ok(())
}

#[test]
fn rejects_non_octets_and_null_required_values() {
    for json in [
        r#"{"claim_path":"/claims/age","value":[256],"salt":[],"merkle_path":[]}"#,
        r#"{"claim_path":"/claims/age","value":[],"salt":[-1],"merkle_path":[]}"#,
        r#"{"claim_path":"/claims/age","value":[],"salt":[],"merkle_path":[[1],[256]]}"#,
        r#"{"claim_path":null,"value":[],"salt":[],"merkle_path":[]}"#,
        r#"{"claim_path":"/claims/age","value":[],"salt":[]}"#,
        r#"{"claim_path":"/claims/age","claim_path":"/claims/name","value":[],"salt":[],"merkle_path":[]}"#,
    ] {
        assert!(serde_json::from_str::<DisclosureItem>(json).is_err());
    }
}
