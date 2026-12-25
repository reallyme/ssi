// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Legacy disclosure JSON compatibility and numeric range checks.

use identity_presentation_vp_sd_jwt::{DisclosureItem, SdJwtVpError};
use reallyme_ssi_proto::generated::legacy_credential::LegacyDisclosureItem;

#[test]
fn preserves_legacy_order_and_array_encoding() -> Result<(), SdJwtVpError> {
    let expected =
        r#"{"claim_path":"/claims/age","value":[0,255],"salt":[],"merkle_path":[[],[1,254]]}"#;
    let record = serde_json::from_str::<LegacyDisclosureItem>(expected)
        .map_err(|_| SdJwtVpError::Serialization)?;
    let item = DisclosureItem::try_from(&record)?;
    assert_eq!(item.claim_path, "/claims/age");
    assert_eq!(item.value, [0, 255]);
    assert!(item.salt.is_empty());
    assert_eq!(item.merkle_path, [vec![], vec![1, 254]]);
    assert_eq!(
        serde_json::to_string(&LegacyDisclosureItem::from(&item))
            .map_err(|_| SdJwtVpError::Serialization)?,
        expected
    );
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
        if let Ok(record) = serde_json::from_str::<LegacyDisclosureItem>(json) {
            assert!(DisclosureItem::try_from(&record).is_err());
        }
    }
}
