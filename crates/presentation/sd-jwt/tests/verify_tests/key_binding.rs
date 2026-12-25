// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#[test]
fn sd_jwt_vp_with_binding_rejects_stale_kb_jwt() {
    let (issuer_pub, issuer_priv) = generate_keypair(Algorithm::Ed25519).unwrap();
    let (holder_pub, holder_priv) = generate_keypair(Algorithm::Ed25519).unwrap();

    let issuer_jwk = Jwk::Okp(OkpJwk {
        kty: "OKP".into(),
        crv: "Ed25519".into(),
        x: bytes_to_base64url(&issuer_pub),
        alg: Some("EdDSA".into()),
        kid: None,
        use_: None,
    });

    let holder_jwk = Jwk::Okp(OkpJwk {
        kty: "OKP".into(),
        crv: "Ed25519".into(),
        x: bytes_to_base64url(&holder_pub),
        alg: Some("EdDSA".into()),
        kid: None,
        use_: None,
    });

    let mut claims = BTreeMap::new();
    claims.insert(
        "age".into(),
        reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(
            &serde_json::json!(42),
        ),
    );

    let mut rng = OsSaltRng;
    let issued = issue_credential(
        base_input(holder_pub.clone(), issuer_pub.clone()),
        &claims,
        Algorithm::Ed25519,
        &issuer_priv,
        &mut rng,
    )
    .unwrap();

    let issuer_sd_jwt = issuer_sd_jwt_for_issued(&issued, &issuer_jwk, &issuer_priv);
    let mut vp = build_sd_jwt_presentation_with_kb_binding(
        &issued.subject_bundle,
        issuer_sd_jwt,
        &["/claims/age".into()],
        &holder_jwk,
        &holder_priv,
        KbJwtBindingInput {
            nonce: "nonce-123",
            aud: "verifier.example",
            iat_unix: 1_720_000_000,
        },
    )
    .unwrap();

    let nonce = "nonce-123";
    let expected_nonce = sha2_256_digest(nonce.as_bytes()).into_bytes();
    let expected_binding = ExpectedKbJwtBinding {
        expected_audience: "verifier.example",
        expected_nonce_32: *expected_nonce,
        now_unix: 1_720_000_000,
        max_iat_age_seconds: 300,
        max_future_iat_skew_seconds: 60,
    };

    // Replace KB-JWT with a token outside the verifier's bounded iat window.
    let mut disclosure_strings = vp
        .disclosures
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    disclosure_strings.sort_unstable();
    let disclosure_set = serde_json::to_vec(&disclosure_strings).unwrap();
    let disclosure_set_hash = sha2_256_digest(&disclosure_set);
    let payload = serde_json::json!({
        "sd_hash": bytes_to_base64url(issued.subject_bundle.envelope_hash.as_slice()),
        "disclosure_set_hash": bytes_to_base64url(disclosure_set_hash.as_bytes()),
        "aud": expected_binding.expected_audience,
        "nonce": nonce,
        "iat": 1_719_999_000,
    });
    let kb_jwt = encode_signed_jwt_with_header_options(
        &payload,
        &holder_jwk,
        &holder_priv,
        &JwtHeaderEncodeOptions::new(Some("kb+jwt".to_owned())),
    )
    .unwrap();
    vp.kb_jwt = Some(kb_jwt);

    let err = verify_sd_jwt_vp_with_binding(
        &vp,
        &issued.envelope,
        &issuer_jwk,
        &issuer_pub,
        Some(&holder_pub),
        expected_binding,
    )
    .unwrap_err();

    assert!((IdentityReason::from(err) == IdentityReason::from(SdJwtVpError::Crypto)));
}

fn ed25519_issuer_jwk(public_key: &[u8]) -> Jwk {
    Jwk::Okp(OkpJwk {
        kty: "OKP".into(),
        crv: "Ed25519".into(),
        x: bytes_to_base64url(public_key),
        alg: Some("EdDSA".into()),
        kid: None,
        use_: None,
    })
}

fn issue_age_credential(
    holder_pub: Vec<u8>,
    issuer_pub: Vec<u8>,
    issuer_priv: &[u8],
    age: u64,
) -> reallyme_credential::committed::issue::IssueResult {
    let mut claims = BTreeMap::new();
    claims.insert(
        "age".into(),
        reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(
            &serde_json::json!(age),
        ),
    );
    let mut rng = OsSaltRng;
    issue_credential(
        base_input(holder_pub, issuer_pub),
        &claims,
        Algorithm::Ed25519,
        issuer_priv,
        &mut rng,
    )
    .unwrap()
}

fn holder_binding_for_nonce(nonce: &str) -> ExpectedKbJwtBinding<'static> {
    ExpectedKbJwtBinding {
        expected_audience: "verifier.example",
        expected_nonce_32: *sha2_256_digest(nonce.as_bytes()).as_bytes(),
        now_unix: TEST_NOW_UNIX,
        max_iat_age_seconds: 300,
        max_future_iat_skew_seconds: 60,
    }
}
