// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::unwrap_used)]

//! Wire compatibility for JWT claims carrying canonical credential envelopes.

use envelopes_jwt_vc::{validate_jwt_vc_claims, JwtVcEnvelopeError, JwtVcPayload};
use reallyme_ssi_proto::generated::legacy_credential::LegacyJwtVcPayload;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[test]
fn canonical_envelope_claims_keep_their_exact_json_bytes() {
    let all_claims = r#"{"iss":"did:test:issuer","sub":"sub\nprivate","nbf":0,"exp":9007199254740993,"iat":1,"jti":"test-id","vc_cbor":"oA","vc_proto":"AQ"}"#;
    let parsed: JwtVcPayload = serde_json::from_str::<LegacyJwtVcPayload>(all_claims)
        .unwrap()
        .into();
    assert_eq!(
        serde_json::to_string(&LegacyJwtVcPayload::from(&parsed)).unwrap(),
        all_claims
    );
    validate_jwt_vc_claims(&parsed).unwrap();

    let with_nulls = r#"{"iss":"issuer","sub":"subject","nbf":null,"exp":null,"jti":null,"vc_cbor":"oA","vc_proto":null,"extension":{"v":true}}"#;
    let parsed: JwtVcPayload = serde_json::from_str::<LegacyJwtVcPayload>(with_nulls)
        .unwrap()
        .into();
    assert_eq!(
        serde_json::to_string(&LegacyJwtVcPayload::from(&parsed)).unwrap(),
        r#"{"iss":"issuer","sub":"subject","vc_cbor":"oA"}"#
    );
}

#[test]
fn canonical_envelope_claim_decode_uses_guarded_fields() {
    fn assert_guard<T: Zeroize + ZeroizeOnDrop>() {}
    assert_guard::<LegacyJwtVcPayload>();
    assert_guard::<JwtVcPayload>();

    let mut claims: LegacyJwtVcPayload =
        serde_json::from_str(r#"{"iss":"issuer","sub":"private","vc_cbor":"oA"}"#).unwrap();
    assert!(!format!("{claims:?}").contains("private"));
    claims.zeroize();
    assert!(claims.sub.is_empty());
    assert!(claims.vc_cbor.is_empty());

    for invalid in [
        r#"{"iss":"issuer","sub":"private","vc_se":"oA"}"#,
        r#"{"iss":"issuer","sub":"private","vc_cbor":"oA","vc_proto":false}"#,
        r#"{"iss":"issuer","sub":"private","vc_cbor":"oA","vc_cbor":"oQ"}"#,
        r#"{"iss":"issuer","sub":"private","vc_cbor":"oA","iat":"1"}"#,
        r#"{"iss":"issuer","sub":"private","vc_cbor":"oA","jti":"unclosed"#,
    ] {
        assert!(serde_json::from_str::<LegacyJwtVcPayload>(invalid).is_err());
    }
}

#[test]
fn invalid_protobuf_is_rejected_after_valid_cbor() {
    let payload: JwtVcPayload = serde_json::from_str::<LegacyJwtVcPayload>(
        r#"{"iss":"issuer","sub":"private","vc_cbor":"oA","vc_proto":"*"}"#,
    )
    .unwrap()
    .into();
    assert_eq!(
        (validate_jwt_vc_claims(&payload))
            .err()
            .map(IdentityReason::from),
        Some(IdentityReason::from(
            JwtVcEnvelopeError::InvalidCredentialEncoding
        ))
    );
}
