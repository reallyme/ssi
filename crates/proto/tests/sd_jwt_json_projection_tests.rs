// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Byte compatibility with the previously emitted SD-JWT JSON projections.

#![cfg(feature = "generated")]
#![allow(clippy::unwrap_used)]

use reallyme_ssi_proto::generated::legacy_credential::{
    JwkThumbprintProjection, SdJwtArrayDigest, SdJwtConfirmation, SdJwtKeyBindingClaims,
};
use serde_json::{json, to_value, to_vec};

#[test]
fn key_binding_keeps_the_existing_bytes_and_integer_width() {
    let hash = "previous-presentation";
    let audience = "https://verifier.example";
    let nonce = "quote\" newline\n \u{03bb}";
    let issued_at = u64::MAX;
    let claims = SdJwtKeyBindingClaims {
        sd_hash: hash.to_owned().into(),
        aud: audience.to_owned().into(),
        nonce: nonce.to_owned().into(),
        iat: issued_at,
    };
    let legacy = json!({
        "sd_hash": hash,
        "aud": audience,
        "nonce": nonce,
        "iat": issued_at,
    });
    assert_eq!(
        to_vec(&to_value(&claims).unwrap()).unwrap(),
        to_vec(&legacy).unwrap()
    );
}

#[test]
fn thumbprint_preimage_has_lexicographic_fields_and_escapes_secrets() {
    let cases = [
        (
            JwkThumbprintProjection::default()
                .with_kty("EC".to_owned())
                .with_crv("P-256".to_owned())
                .with_x("x".to_owned())
                .with_y("y".to_owned()),
            r#"{"crv":"P-256","kty":"EC","x":"x","y":"y"}"#,
        ),
        (
            JwkThumbprintProjection::default()
                .with_kty("OKP".to_owned())
                .with_crv("Ed25519".to_owned())
                .with_x("x".to_owned()),
            r#"{"crv":"Ed25519","kty":"OKP","x":"x"}"#,
        ),
        (
            JwkThumbprintProjection::default()
                .with_kty("RSA".to_owned())
                .with_e("AQAB".to_owned())
                .with_n("n".to_owned()),
            r#"{"e":"AQAB","kty":"RSA","n":"n"}"#,
        ),
        (
            JwkThumbprintProjection::default()
                .with_kty("oct".to_owned())
                .with_k("key\"\u{0000}".to_owned()),
            r#"{"k":"key\"\u0000","kty":"oct"}"#,
        ),
    ];
    for (projection, expected) in cases {
        assert_eq!(to_vec(&projection).unwrap(), expected.as_bytes());
    }
}

#[test]
fn digest_and_confirmation_keep_the_existing_bytes() {
    let digest = SdJwtArrayDigest {
        digest: "digest".to_owned().into(),
    };
    let encoded = to_vec(&to_value(&digest).unwrap()).unwrap();
    assert_eq!(encoded, br#"{"...":"digest"}"#);

    let jwk = br#"{"x":"public-point","crv":"Ed25519","kty":"OKP"}"#;
    let confirmation = SdJwtConfirmation {
        jwk: jwk.to_vec().into(),
    };
    let legacy = json!({"jwk": serde_json::from_slice::<serde_json::Value>(jwk).unwrap()});
    assert_eq!(
        to_vec(&to_value(&confirmation).unwrap()).unwrap(),
        to_vec(&legacy).unwrap()
    );
}
