// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#[test]
fn jwk_thumbprint_supports_okp_and_rsa_required_members() -> Result<(), OauthError> {
    let okp = json!({"kty":"OKP","crv":"Ed25519","x":"public-okp-key"});
    let rsa = json!({"kty":"RSA","e":"AQAB","n":"public-rsa-modulus"});

    let okp_thumbprint = jwk_thumbprint(&guarded_key(&okp))?;
    let rsa_thumbprint = jwk_thumbprint(&guarded_key(&rsa))?;

    assert!(!okp_thumbprint.is_empty());
    assert!(!rsa_thumbprint.is_empty());
    assert_ne!(okp_thumbprint, rsa_thumbprint);
    Ok(())
}

#[test]
fn jwk_thumbprint_vectors_match_or_fail_closed() -> Result<(), OauthError> {
    let suite: JwkThumbprintVectorSuite =
        serde_json::from_str(include_str!("../fixtures/jwk-thumbprint.json"))
            .map_err(|_| OauthError::new(Reason::InvalidDpopProof))?;

    assert!(!suite.cases.is_empty());

    for case in suite.cases {
        let result = jwk_thumbprint(&guarded_key(&case.jwk));
        match (case.expected_thumbprint, case.expected_error.as_deref()) {
            (Some(expected), None) => {
                let actual = result?;
                assert_eq!(actual, expected, "{}", case.id);
            }
            (None, Some("InvalidDpopProof")) => {
                assert_eq!(
                    result.err().map(|error| error.reason()),
                    Some(Reason::InvalidDpopProof),
                    "{}",
                    case.id
                );
            }
            _ => return Err(OauthError::new(Reason::InvalidDpopProof)),
        }
    }

    Ok(())
}

#[test]
fn jwk_thumbprint_positive_vectors_match() -> Result<(), OauthError> {
    let suite: JwkThumbprintVectorSuite =
        serde_json::from_str(include_str!("../fixtures/jwk-thumbprint.json"))
            .map_err(|_| OauthError::new(Reason::InvalidDpopProof))?;

    let mut matched = false;
    for case in suite.cases {
        if let Some(expected) = case.expected_thumbprint {
            let actual = jwk_thumbprint(&guarded_key(&case.jwk))?;
            assert_eq!(actual, expected, "{}", case.id);
            matched = true;
        }
    }

    assert!(matched);
    Ok(())
}

#[test]
fn jwk_thumbprint_negative_vectors_fail_closed() -> Result<(), OauthError> {
    let suite: JwkThumbprintVectorSuite =
        serde_json::from_str(include_str!("../fixtures/jwk-thumbprint.json"))
            .map_err(|_| OauthError::new(Reason::InvalidDpopProof))?;

    let mut matched = false;
    for case in suite.cases {
        if case.expected_error.as_deref() == Some("InvalidDpopProof") {
            assert_eq!(
                jwk_thumbprint(&guarded_key(&case.jwk))
                    .err()
                    .map(|error| error.reason()),
                Some(Reason::InvalidDpopProof),
                "{}",
                case.id
            );
            matched = true;
        }
    }

    assert!(matched);
    Ok(())
}

#[test]
fn jwk_thumbprint_rejects_missing_required_member() {
    let result = jwk_thumbprint(&guarded_key(
        &json!({"kty":"EC","crv":"P-256","x":"x-coordinate"}),
    ));

    assert_eq!(
        result.err().map(|error| error.reason()),
        Some(Reason::InvalidDpopProof)
    );
}

#[test]
fn jwk_thumbprint_rejects_oversized_required_member() {
    let result = jwk_thumbprint(&guarded_key(&json!({
        "kty": "RSA",
        "e": "AQAB",
        "n": "n".repeat(8_193)
    })));

    assert_eq!(
        result.err().map(|error| error.reason()),
        Some(Reason::InvalidDpopProof)
    );
}

#[test]
fn dpop_header_rejects_symmetric_algorithm() {
    // RFC 9449 §4.2: only registered asymmetric algorithms are accepted.
    let result = DpopHeader::new(
        "HS256".to_owned(),
        guarded_key(&json!({"kty":"EC","crv":"P-256","x":"x","y":"y"})),
    );
    assert_eq!(
        result.err().map(|error| error.reason()),
        Some(Reason::InvalidDpopProof)
    );
}

#[test]
fn dpop_header_rejects_symmetric_jwk() {
    // A symmetric `oct` key (with `k`) must never be accepted as a proof key.
    let result = DpopHeader::new(
        "ES256".to_owned(),
        guarded_key(&json!({"kty":"oct","k":"c2VjcmV0"})),
    );
    assert_eq!(
        result.err().map(|error| error.reason()),
        Some(Reason::InvalidDpopProof)
    );
}

#[test]
fn dpop_header_rejects_algorithm_confusion_and_alternate_key_material() {
    let cases = [
        json!({"kty":"RSA","e":"AQAB","n":"public-modulus"}),
        json!({"kty":"EC","crv":"P-256","x":"x","y":"y","alg":"ES384"}),
        json!({"kty":"EC","crv":"P-256","x":"x","y":"y","x5c":["certificate"]}),
    ];

    for jwk in cases {
        assert_eq!(
            DpopHeader::new("ES256".to_owned(), guarded_key(&jwk))
                .err()
                .map(|error| error.reason()),
            Some(Reason::InvalidDpopProof)
        );
    }
}

#[test]
fn metadata_accepts_par_dpop_and_s256() -> Result<(), OauthError> {
    valid_authorization_server_metadata().validate()
}

#[test]
fn metadata_round_trips_client_attestation_challenge_endpoint() -> Result<(), OauthError> {
    let metadata = valid_authorization_server_metadata();
    let encoded = metadata.to_json()?;
    let decoded = AuthorizationServerMetadata::parse_json(&encoded)?;
    assert_eq!(
        decoded.challenge_endpoint.as_deref(),
        Some("https://as.example/challenge")
    );
    Ok(())
}

#[test]
fn metadata_rejects_malformed_and_non_https_challenge_endpoints() {
    for challenge_endpoint in ["not-a-url", "http://as.example/challenge"] {
        let mut metadata = valid_authorization_server_metadata();
        metadata.challenge_endpoint = Some(challenge_endpoint.to_owned());
        assert_eq!(
            metadata.validate().err().map(|error| error.reason()),
            Some(Reason::InvalidUrl)
        );
    }
}

#[test]
fn metadata_rejects_oversized_documents_before_deserialization() {
    const OVERSIZED_PADDING_BYTES: usize = 65_536;
    let padding = "x".repeat(OVERSIZED_PADDING_BYTES);
    let document = format!(
        r#"{{"issuer":"https://as.example","challenge_endpoint":"https://as.example/challenge","padding":"{padding}"}}"#
    );
    assert_eq!(
        AuthorizationServerMetadata::parse_json(&document)
            .err()
            .map(|error| error.reason()),
        Some(Reason::InvalidJson)
    );
}

#[test]
fn metadata_round_trips_refresh_token_grant_support() -> Result<(), OauthError> {
    let mut metadata = valid_authorization_server_metadata();
    metadata.grant_types_supported =
        Some(vec![GrantType::AuthorizationCode, GrantType::RefreshToken]);

    let encoded = metadata.to_json()?;
    let decoded = AuthorizationServerMetadata::parse_json(&encoded)?;
    assert_eq!(
        decoded.grant_types_supported,
        metadata.grant_types_supported
    );
    Ok(())
}

#[test]
fn metadata_rejects_unsupported_pkce_method() {
    let mut metadata = valid_authorization_server_metadata();
    metadata.code_challenge_methods_supported = Some(vec!["plain".to_owned()]);

    assert_eq!(
        metadata.validate().err().map(|error| error.reason()),
        Some(Reason::InvalidPkce)
    );
}

#[test]
fn metadata_rejects_duplicate_json_members() {
    let result = AuthorizationServerMetadata::parse_json(
        r#"{"issuer":"https://as.example","issuer":"https://attacker.example"}"#,
    );

    assert_eq!(
        result.err().map(|error| error.reason()),
        Some(Reason::InvalidJson)
    );
}
