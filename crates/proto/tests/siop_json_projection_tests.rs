// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Compatibility and ownership checks for the SIOP JSON projection.

#![cfg(feature = "generated")]
#![allow(clippy::unwrap_used)]

use reallyme_ssi_proto::generated::legacy_siop::LegacySiopIdTokenClaims;
use zeroize::Zeroize;

#[test]
fn siop_json_retains_numeric_dates_audience_and_optional_members() {
    for (audience, emitted) in [
        (r#""client""#, r#""client""#),
        (r#"["client"]"#, r#""client""#),
        (r#"["first","second"]"#, r#"["first","second"]"#),
        ("[]", "[]"),
    ] {
        let json = format!(
            r#"{{"iss":"issuer","sub":"subject","aud":{audience},"nonce":"nonce","iat":-1,"exp":9223372036854775807}}"#
        );
        let claims: LegacySiopIdTokenClaims = serde_json::from_str(&json).unwrap();
        assert_eq!(
            serde_json::to_string(&claims).unwrap(),
            format!(
                r#"{{"iss":"issuer","sub":"subject","aud":{emitted},"nonce":"nonce","iat":-1,"exp":9223372036854775807}}"#
            )
        );
    }
}

#[test]
fn siop_json_rejects_partial_and_ambiguous_claims() {
    for invalid in [
        r#"{"iss":"issuer","sub":"subject","aud":["first",null],"nonce":"nonce","iat":1,"exp":2}"#,
        r#"{"iss":"issuer","sub":"subject","aud":null,"nonce":"nonce","iat":1,"exp":2}"#,
        r#"{"iss":"issuer","sub":"subject","aud":"client","nonce":"nonce","iat":1}"#,
        r#"{"iss":"issuer","sub":"subject","aud":"client","nonce":"nonce","iat":1,"exp":"2"}"#,
        r#"{"iss":"issuer","sub":"subject","aud":"client","nonce":"nonce","iat":1,"exp":2,"sub_jwk":{"kty":"OKP","crv":"Ed25519","x":null}}"#,
        r#"{"iss":"issuer","iss":"duplicate","sub":"subject","aud":"client","nonce":"nonce","iat":1,"exp":2}"#,
    ] {
        assert!(serde_json::from_str::<LegacySiopIdTokenClaims>(invalid).is_err());
    }
}

#[test]
fn siop_projection_redacts_and_clears_all_claims() {
    let mut claims: LegacySiopIdTokenClaims = serde_json::from_str(
        r#"{"iss":"issuer","sub":"subject","aud":["client","second"],"azp":"party","nonce":"nonce","iat":1,"exp":2,"sub_jwk":{"kty":"OKP","crv":"Ed25519","x":"coordinate"}}"#,
    )
    .unwrap();
    assert!(!format!("{claims:?}").contains("coordinate"));
    assert!(!format!("{claims:?}").contains("issuer"));
    claims.zeroize();
    assert!(claims.iss.is_empty());
    assert!(claims.sub.is_empty());
    assert!(claims.aud.is_empty());
    assert!(claims.azp.is_none());
    assert!(claims.nonce.is_empty());
    assert_eq!(claims.iat, 0);
    assert_eq!(claims.exp, 0);
    assert!(!claims.sub_jwk.is_set());
}
