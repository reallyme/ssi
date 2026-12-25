// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::unwrap_used)]

//! Wire compatibility for the legacy credential-model JWT claims.

use identity_vc_jwt::VcJwtPayload;
use reallyme_ssi_proto::generated::legacy_credential::LegacyVcJwtPayload;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[test]
fn legacy_claims_keep_their_exact_json_bytes() {
    let all_claims = r#"{"iss":"did:test:issuer","sub":"sub\nprivate","nbf":0,"exp":9007199254740993,"iat":1,"jti":"test-id","vc_se":"oA","vc_proto":"AQ"}"#;
    let parsed: VcJwtPayload = serde_json::from_str::<LegacyVcJwtPayload>(all_claims)
        .unwrap()
        .into();
    assert_eq!(
        serde_json::to_string(&LegacyVcJwtPayload::from(&parsed)).unwrap(),
        all_claims
    );
    assert_eq!(format!("{parsed:?}"), "VcJwtPayload([REDACTED])");

    let with_nulls = r#"{"iss":"issuer","sub":"subject","nbf":null,"iat":null,"jti":null,"vc_se":"oA","vc_proto":null,"extension":{"v":true}}"#;
    let parsed: VcJwtPayload = serde_json::from_str::<LegacyVcJwtPayload>(with_nulls)
        .unwrap()
        .into();
    assert_eq!(
        serde_json::to_string(&LegacyVcJwtPayload::from(&parsed)).unwrap(),
        r#"{"iss":"issuer","sub":"subject","vc_se":"oA"}"#
    );
}

#[test]
fn legacy_claim_decode_uses_guarded_fields_and_rejects_invalid_records() {
    fn assert_guard<T: Zeroize + ZeroizeOnDrop>() {}
    assert_guard::<LegacyVcJwtPayload>();

    let mut claims: LegacyVcJwtPayload =
        serde_json::from_str(r#"{"iss":"issuer","sub":"private","vc_se":"oA"}"#).unwrap();
    assert!(!format!("{claims:?}").contains("private"));
    claims.zeroize();
    assert!(claims.sub.is_empty());
    assert!(claims.vc_se.is_empty());

    for invalid in [
        r#"{"iss":"issuer","sub":"private","vc_cbor":"oA"}"#,
        r#"{"iss":"issuer","sub":"private","vc_se":"oA","vc_proto":false}"#,
        r#"{"iss":"issuer","sub":"private","vc_se":"oA","vc_se":"oQ"}"#,
        r#"{"iss":"issuer","sub":"private","vc_se":"oA","iat":"1"}"#,
        r#"{"iss":"issuer","sub":"private","vc_se":"oA","jti":"unclosed"#,
    ] {
        assert!(serde_json::from_str::<LegacyVcJwtPayload>(invalid).is_err());
    }
}
