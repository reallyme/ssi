// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Byte compatibility and admission of generated metadata projections.

#![allow(clippy::unwrap_used)]

use reallyme_openid_oauth::{AuthorizationServerMetadata, Reason};
use reallyme_ssi_proto::generated::legacy_oauth::{
    LegacyAuthorizationServerMetadata, LegacyMetadataStringList,
};

#[test]
fn metadata_retains_field_order_booleans_lists_and_grant_labels() {
    let json = r#"{"issuer":"https://issuer.example","authorization_endpoint":"https://issuer.example/authorize","token_endpoint":"https://issuer.example/token","pushed_authorization_request_endpoint":"https://issuer.example/par","challenge_endpoint":"https://issuer.example/challenge","jwks_uri":"https://issuer.example/jwks","grant_types_supported":["authorization_code","refresh_token","urn:ietf:params:oauth:grant-type:pre-authorized_code"],"response_types_supported":["code"],"code_challenge_methods_supported":["S256"],"dpop_signing_alg_values_supported":["ES256"],"require_pushed_authorization_requests":false,"token_endpoint_auth_methods_supported":["attest_jwt_client_auth"],"authorization_response_iss_parameter_supported":true,"client_attestation_signing_alg_values_supported":["ES256"],"client_attestation_pop_signing_alg_values_supported":["ES256"]}"#;
    let metadata = AuthorizationServerMetadata::parse_json(json).unwrap();
    assert_eq!(metadata.to_json().unwrap(), json);
    let decoded: LegacyAuthorizationServerMetadata = serde_json::from_str(json).unwrap();
    assert_eq!(serde_json::to_string(&decoded).unwrap(), json);
}

#[test]
fn metadata_preserves_absent_empty_and_null_option_behavior() {
    let mut metadata =
        AuthorizationServerMetadata::new("https://issuer.example".to_owned()).unwrap();
    assert_eq!(
        metadata.to_json().unwrap(),
        r#"{"issuer":"https://issuer.example"}"#
    );
    metadata.response_types_supported = Some(Vec::new());
    assert_eq!(
        metadata.to_json().unwrap_err().reason(),
        Reason::MissingRequiredValue
    );
    // The wire format can represent an empty list even though validation rejects it.
    assert_eq!(
        serde_json::to_string(
            &LegacyAuthorizationServerMetadata::default()
                .with_issuer("https://issuer.example".to_owned())
                .with_response_types_supported(LegacyMetadataStringList::default())
        )
        .unwrap(),
        r#"{"issuer":"https://issuer.example","response_types_supported":[]}"#
    );
    let nulls = r#"{"issuer":"https://issuer.example","authorization_endpoint":null,"grant_types_supported":null,"response_types_supported":null,"require_pushed_authorization_requests":null}"#;
    let decoded = AuthorizationServerMetadata::parse_json(nulls).unwrap();
    assert_eq!(
        decoded.to_json().unwrap(),
        r#"{"issuer":"https://issuer.example"}"#
    );
}

#[test]
fn metadata_retains_invalid_json_and_domain_error_distinctions() {
    for invalid in [
        r#"{"issuer":"https://issuer.example","response_types_supported":["code",null]}"#,
        r#"{"issuer":"https://issuer.example","grant_types_supported":["authorization_code","invalid grant"]}"#,
        r#"{"issuer":"https://issuer.example","require_pushed_authorization_requests":"false"}"#,
        r#"{"issuer":"https://issuer.example","issuer":"https://other.example"}"#,
    ] {
        assert_eq!(
            AuthorizationServerMetadata::parse_json(invalid)
                .unwrap_err()
                .reason(),
            Reason::InvalidJson
        );
    }
    let domain_invalid =
        r#"{"issuer":"https://issuer.example","code_challenge_methods_supported":["plain"]}"#;
    assert_eq!(
        AuthorizationServerMetadata::parse_json(domain_invalid)
            .unwrap_err()
            .reason(),
        Reason::InvalidPkce
    );
    // The original GrantType enum also admits Serde's unit-variant object.
    let enum_object = r#"{"issuer":"https://issuer.example","grant_types_supported":[{"authorization_code":null}]}"#;
    let metadata = AuthorizationServerMetadata::parse_json(enum_object).unwrap();
    assert_eq!(
        metadata.to_json().unwrap(),
        r#"{"issuer":"https://issuer.example","grant_types_supported":["authorization_code"]}"#
    );
}

#[test]
fn metadata_uses_supported_grants_from_an_explicit_list() {
    let metadata = AuthorizationServerMetadata::parse_json(
        r#"{"issuer":"https://issuer.example","grant_types_supported":["implicit","authorization_code","https://as.example/custom"]}"#,
    ).unwrap();
    assert_eq!(
        metadata.grant_types_supported,
        Some(vec![reallyme_openid_oauth::GrantType::AuthorizationCode])
    );
    let unsupported = AuthorizationServerMetadata::parse_json(
        r#"{"issuer":"https://issuer.example","grant_types_supported":["implicit"]}"#,
    );
    assert_eq!(
        unsupported.unwrap_err().reason(),
        Reason::MissingRequiredValue
    );
}
