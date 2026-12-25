// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#[test]
fn verify_sd_jwt_rejects_wrong_key_binding_policy_claims() {
    let issuer = gen_ed25519();
    let holder = gen_ed25519();
    let issuer_payload = json!({
        "iss": "https://example.com/issuer",
        "vct": "urn:example:test",
        "iat": 1683000000u64,
        "_sd_alg": "sha-256",
        "cnf": {"jwk": holder.jwk},
    });
    let issuer_signed_jwt = encode_signed_jwt_with_header_options(
        &issuer_payload,
        &issuer.jwk,
        &issuer.private,
        &JwtHeaderEncodeOptions::new(Some("dc+sd-jwt".to_owned())),
    )
    .expect("issuer JWT");
    let compact_without_kb = serialize_sd_jwt_compact(&issuer_signed_jwt, &[]).expect("compact");
    let sd_hash = bytes_to_base64url(
        &hash_digest(HashAlgorithm::Sha2_256, compact_without_kb.as_bytes()).expect("hash"),
    );
    let kb_payload = json!({
        "sd_hash": sd_hash,
        "aud": "https://verifier.example",
        "nonce": "nonce-123",
        "iat": 1683000001u64,
        "exp": 1683000300u64,
    });
    let kb_jwt = encode_signed_jwt_with_header_options(
        &kb_payload,
        &holder.jwk,
        &holder.private,
        &JwtHeaderEncodeOptions::new(Some("kb+jwt".to_owned())),
    )
    .expect("KB JWT");
    let compact = format!("{compact_without_kb}{kb_jwt}");

    for (case, expected_audience, expected_nonce, now_unix) in [
        (
            "wrong audience",
            "https://different.example",
            "nonce-123",
            1_683_000_002,
        ),
        (
            "wrong nonce",
            "https://verifier.example",
            "different-nonce",
            1_683_000_002,
        ),
        (
            "stale issued-at",
            "https://verifier.example",
            "nonce-123",
            1_683_000_302,
        ),
        (
            "future issued-at",
            "https://verifier.example",
            "nonce-123",
            1_682_999_940,
        ),
    ] {
        let err = verify_sd_jwt(
            &compact,
            &issuer.jwk,
            &issuer.public,
            &SdJwtVerificationOptions {
                require_key_binding: true,
                key_binding: Some(KeyBindingVerificationOptions {
                    holder_jwk: &holder.jwk,
                    holder_public_key: &holder.public,
                    expected_audience,
                    expected_nonce,
                    now_unix,
                    max_future_iat_skew_seconds: 60,
                    max_iat_age_seconds: 300,
                }),
                ..SdJwtVerificationOptions::new(VERIFY_NOW_UNIX)
            },
        )
        .expect_err(case);

        assert!(
            (IdentityReason::from(err)
                == IdentityReason::from(SdJwtEnvelopeError::InvalidKeyBindingJwt)),
            "unexpected error for {case}"
        );
    }
}

#[test]
fn verify_sd_jwt_rejects_wrong_key_binding_sd_hash() {
    let issuer = gen_ed25519();
    let holder = gen_ed25519();
    let issuer_payload = json!({
        "iss": "https://example.com/issuer",
        "vct": "urn:example:test",
        "iat": 1683000000u64,
        "_sd_alg": "sha-256",
        "cnf": {"jwk": holder.jwk},
    });
    let issuer_signed_jwt = encode_signed_jwt_with_header_options(
        &issuer_payload,
        &issuer.jwk,
        &issuer.private,
        &JwtHeaderEncodeOptions::new(Some("dc+sd-jwt".to_owned())),
    )
    .expect("issuer JWT");
    let compact_without_kb = serialize_sd_jwt_compact(&issuer_signed_jwt, &[]).expect("compact");
    let kb_payload = json!({
        "sd_hash": "not-the-presented-sd-jwt",
        "aud": "https://verifier.example",
        "nonce": "nonce-123",
        "iat": 1683000001u64,
        "exp": 1683000300u64,
    });
    let kb_jwt = encode_signed_jwt_with_header_options(
        &kb_payload,
        &holder.jwk,
        &holder.private,
        &JwtHeaderEncodeOptions::new(Some("kb+jwt".to_owned())),
    )
    .expect("KB JWT");
    let compact = format!("{compact_without_kb}{kb_jwt}");

    let err = verify_sd_jwt(
        &compact,
        &issuer.jwk,
        &issuer.public,
        &SdJwtVerificationOptions {
            require_key_binding: true,
            key_binding: Some(KeyBindingVerificationOptions {
                holder_jwk: &holder.jwk,
                holder_public_key: &holder.public,
                expected_audience: "https://verifier.example",
                expected_nonce: "nonce-123",
                now_unix: 1683000002u64,
                max_future_iat_skew_seconds: 60,
                max_iat_age_seconds: 300,
            }),
            ..SdJwtVerificationOptions::new(VERIFY_NOW_UNIX)
        },
    )
    .expect_err("wrong sd_hash must fail");

    assert!(
        (IdentityReason::from(err)
            == IdentityReason::from(SdJwtEnvelopeError::InvalidKeyBindingJwt))
    );
}

#[test]
fn verify_sd_jwt_rejects_missing_required_key_binding() {
    let issuer = gen_ed25519();
    let issuer_payload = json!({
        "iss": "https://example.com/issuer",
        "vct": "urn:example:test",
        "iat": 1683000000u64,
        "_sd_alg": "sha-256",
    });
    let issuer_signed_jwt = encode_signed_jwt_with_header_options(
        &issuer_payload,
        &issuer.jwk,
        &issuer.private,
        &JwtHeaderEncodeOptions::new(Some("dc+sd-jwt".to_owned())),
    )
    .expect("issuer JWT");
    let compact = serialize_sd_jwt_compact(&issuer_signed_jwt, &[]).expect("compact");

    let err = verify_sd_jwt(
        &compact,
        &issuer.jwk,
        &issuer.public,
        &SdJwtVerificationOptions {
            require_key_binding: true,
            ..SdJwtVerificationOptions::new(VERIFY_NOW_UNIX)
        },
    )
    .expect_err("missing required KB-JWT must fail");

    assert!(
        (IdentityReason::from(err)
            == IdentityReason::from(SdJwtEnvelopeError::InvalidKeyBindingJwt))
    );
}

#[test]
fn process_sd_jwt_payload_rejects_unmatched_disclosure() {
    let disclosure = create_object_property_disclosure(
        "MDEyMzQ1Njc4OWFiY2RlZg",
        "name",
        LegacyJsonValue::from_json_value(&json!("value")),
    )
    .expect("valid disclosure must encode");
    let err = process_sd_jwt_payload(
        LegacyJsonValue::from_json_value(&json!({"iss": "issuer", "_sd_alg": "sha-256"})),
        &[disclosure.encoded().to_owned()],
        SdJwtProcessingPolicy::default(),
    )
    .expect_err("unmatched disclosure must fail");

    assert!(
        (IdentityReason::from(err)
            == IdentityReason::from(SdJwtEnvelopeError::UnmatchedDisclosure))
    );
}

#[test]
fn process_sd_jwt_payload_rejects_duplicate_digests() {
    let err = process_sd_jwt_payload(
        LegacyJsonValue::from_json_value(&json!({"_sd": ["same", "same"], "_sd_alg": "sha-256"})),
        &[],
        SdJwtProcessingPolicy::default(),
    )
    .expect_err("duplicate digests must fail closed");

    assert!(
        (IdentityReason::from(err) == IdentityReason::from(SdJwtEnvelopeError::DuplicateDigest))
    );
}

#[test]
fn process_sd_jwt_payload_rejects_malicious_depth() {
    let err = process_sd_jwt_payload(
        LegacyJsonValue::from_json_value(&json!({"nested": {"nested": {"nested": true}}})),
        &[],
        SdJwtProcessingPolicy {
            max_depth: 1,
            max_nodes: 16,
        },
    )
    .expect_err("oversized recursive payload must fail closed");

    assert!(
        (IdentityReason::from(err)
            == IdentityReason::from(SdJwtEnvelopeError::ProcessingDepthExceeded))
    );
}
