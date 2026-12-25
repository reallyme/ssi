// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Admission and byte compatibility for generated status-list JWT claims.

#![allow(clippy::unwrap_used)]

use reallyme_credential_status::{TokenStatusListClaims, TokenStatusListPayload};
use reallyme_ssi_proto::generated::legacy_token_status::{
    LegacyTokenStatusListClaims, LegacyTokenStatusListPayload,
};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;

#[test]
fn status_claims_preserve_field_order_optional_values_and_integer_width() {
    for json in [
        r#"{"sub":"https://issuer.example/status","iat":18446744073709551615,"status_list":{"bits":1,"lst":"compressed"}}"#,
        r#"{"sub":"https://issuer.example/status","iat":0,"exp":0,"ttl":0,"status_list":{"bits":255,"lst":"compressed","aggregation_uri":"https://issuer.example/aggregate"}}"#,
    ] {
        let wire: LegacyTokenStatusListClaims = serde_json::from_str(json).unwrap();
        let claims = TokenStatusListClaims::try_from(&wire).unwrap();
        assert_eq!(
            serde_json::to_string(&LegacyTokenStatusListClaims::from(&claims)).unwrap(),
            json
        );
    }
}

#[test]
fn bounded_compression_preserves_the_existing_status_bytes() {
    use std::io::Write;

    use flate2::{write::ZlibEncoder, Compression};
    use reallyme_codec::base64url::bytes_to_base64url;
    use reallyme_credential_status::{
        build_token_status_list_payload, pack_token_status_values, TokenStatusBits,
    };

    for length in [1, 8, 1024, 65_536] {
        let values: Vec<u8> = (0..length).map(|index| u8::from(index % 3 == 0)).collect();
        let packed = pack_token_status_values(&values, TokenStatusBits::One).unwrap();
        let mut legacy = ZlibEncoder::new(Vec::new(), Compression::best());
        legacy.write_all(&packed).unwrap();
        let expected = bytes_to_base64url(&legacy.finish().unwrap());
        let actual = build_token_status_list_payload(&values, TokenStatusBits::One, None).unwrap();
        assert_eq!(actual.lst, expected);
    }
}

#[test]
fn status_claims_retain_required_fields_and_strict_payload_admission() {
    for invalid in [
        r#"{"sub":"private","iat":1}"#,
        r#"{"sub":"private","iat":1,"status_list":null}"#,
        r#"{"sub":"private","iat":1,"status_list":{"bits":256,"lst":"private"}}"#,
        r#"{"sub":"private","iat":1,"status_list":{"bits":1,"lst":"private","extra":"value"}}"#,
        r#"{"sub":"private","iat":1,"status_list":{"bits":1,"lst":null}}"#,
        r#"{"sub":"private","sub":"duplicate","iat":1,"status_list":{"bits":1,"lst":"private"}}"#,
    ] {
        if let Ok(wire) = serde_json::from_str::<LegacyTokenStatusListClaims>(invalid) {
            assert!(TokenStatusListClaims::try_from(&wire).is_err());
        }
    }
    let wire: LegacyTokenStatusListPayload =
        serde_json::from_str(r#"{"bits":1,"lst":"private","aggregation_uri":null}"#).unwrap();
    let payload = TokenStatusListPayload::try_from(&wire).unwrap();
    assert_eq!(
        serde_json::to_string(&LegacyTokenStatusListPayload::from(&payload)).unwrap(),
        r#"{"bits":1,"lst":"private"}"#
    );
}

#[cfg(any(feature = "native", feature = "wasm"))]
#[test]
fn certificate_header_rejects_arrays_nulls_duplicates_and_partial_chains_before_resolution() {
    use reallyme_codec::base64url::bytes_to_base64url;
    use reallyme_credential_status::{
        verify_token_status_list_jwt_with_x5c, TokenStatusListError, TokenStatusListFreshnessPolicy,
    };

    for header in [
        r#"["ES256","statuslist+jwt",["YQ=="]]"#,
        r#"{"alg":null,"typ":"statuslist+jwt","x5c":["YQ=="]}"#,
        r#"{"alg":"ES256","typ":null,"x5c":["YQ=="]}"#,
        r#"{"alg":"ES256","typ":"statuslist+jwt","x5c":null}"#,
        r#"{"alg":"ES256","typ":"statuslist+jwt","x5c":["YQ==",null]}"#,
        r#"{"alg":"ES256","alg":"ES256","typ":"statuslist+jwt","x5c":["YQ=="]}"#,
        r#"{"alg":"ES256","typ":"statuslist+jwt","x5c":["YQ==","***"]}"#,
        r#"{"alg":"ES256","typ":"statuslist+jwt","x5c":["YQ=="],"jwk":{}}"#,
    ] {
        let token = format!("{}.e30.YQ", bytes_to_base64url(header.as_bytes()));
        let mut resolved = false;
        let result = verify_token_status_list_jwt_with_x5c(
            &token,
            |_, _| {
                resolved = true;
                None
            },
            "https://issuer.example/status",
            1,
            TokenStatusListFreshnessPolicy::default(),
        );
        assert!(
            ((result).err().map(IdentityReason::from)
                == Some(IdentityReason::from(
                    TokenStatusListError::InvalidCertificateChain
                )))
        );
        assert!(!resolved);
    }
}
