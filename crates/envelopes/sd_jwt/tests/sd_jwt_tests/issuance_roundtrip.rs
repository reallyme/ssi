// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#[test]
fn issue_sd_jwt_top_level_roundtrip_verifies() {
    let issuer = gen_ed25519();
    let claims = json!({
        "iss": "https://example.com/issuer",
        "vct": "urn:example:test",
        "given_name": "Max",
        "family_name": "Mustermann",
        "address": {
            "street_address": "Schulstr. 12",
            "locality": "Schulpforta",
        },
    });
    let mut salts = DeterministicSaltSource::new();

    let issued = issue_sd_jwt(
        SdJwtIssuanceInput {
            claims: claim_fixture(claims.clone()),
            issuer_jwk: &issuer.jwk,
            issuer_private_key: &issuer.private,
            policy: SdJwtIssuancePolicy::default(),
        },
        &mut salts,
    )
    .expect("valid SD-JWT issuance must succeed");

    // `iss` is a registered SD-JWT VC claim and stays in the issuer payload.
    assert_eq!(issued.records.len(), 3);
    assert_eq!(
        serde_json::to_value(&issued
            .issuer_payload).expect("serializable JSON fixture")
            .get("iss")
            .and_then(Value::as_str),
        Some("https://example.com/issuer")
    );
    assert!(serde_json::to_value(&issued.issuer_payload).expect("serializable JSON fixture").get("_sd").is_some());
    assert_eq!(
        serde_json::to_value(&issued
            .issuer_payload).expect("serializable JSON fixture")
            .get("_sd_alg")
            .and_then(Value::as_str),
        Some("sha-256")
    );
    assert!(issued.issuer_payload.get("given_name").is_none());

    let verified = verify_sd_jwt(
        &issued.compact,
        &issuer.jwk,
        &issuer.public,
        &SdJwtVerificationOptions::new(VERIFY_NOW_UNIX),
    )
    .expect("issued SD-JWT must verify");

    assert_eq!(verified.issuer_payload(), &issued.issuer_payload);
    assert_eq!(&serde_json::to_value(verified.resolved_payload()).expect("serializable JSON fixture"), &claims);
}

#[test]
fn issue_sd_jwt_all_levels_supports_array_elements_and_decoys() {
    let issuer = gen_ed25519();
    let claims = json!({
        "iss": "https://example.com/issuer",
        "vct": "urn:example:test",
        "given_name": "Max",
        "roles": ["driver", "resident"],
        "address": {
            "street_address": "Schulstr. 12",
            "locality": "Schulpforta",
        },
    });
    let policy = SdJwtIssuancePolicy {
        disclosure_strategy: SdJwtDisclosureStrategy::AllLevels,
        decoys: DecoyPolicy {
            object_decoys: 1,
            array_decoys: 1,
        },
        ..SdJwtIssuancePolicy::default()
    };
    let mut salts = DeterministicSaltSource::new();

    let issued = issue_sd_jwt(
        SdJwtIssuanceInput {
            claims: claim_fixture(claims.clone()),
            issuer_jwk: &issuer.jwk,
            issuer_private_key: &issuer.private,
            policy,
        },
        &mut salts,
    )
    .expect("valid nested SD-JWT issuance must succeed");

    assert!(issued.records.len() >= 7);
    assert!(contains_decoy_digest(
        &serde_json::to_value(&issued.issuer_payload).expect("serializable JSON fixture")
    ));

    let verified = verify_sd_jwt(
        &issued.compact,
        &issuer.jwk,
        &issuer.public,
        &SdJwtVerificationOptions::new(VERIFY_NOW_UNIX),
    )
    .expect("nested issued SD-JWT must verify");

    assert_eq!(&serde_json::to_value(verified.resolved_payload()).expect("serializable JSON fixture"), &claims);
}

#[test]
fn issue_sd_jwt_rejects_reserved_claim_names() {
    let issuer = gen_ed25519();
    let mut salts = DeterministicSaltSource::new();
    let err = issue_sd_jwt(
        SdJwtIssuanceInput {
            claims: claim_fixture(json!({
                "iss": "https://example.com/issuer",
                "vct": "https://example.com/credentials/example",
                "_sd": [],
            })),
            issuer_jwk: &issuer.jwk,
            issuer_private_key: &issuer.private,
            policy: SdJwtIssuancePolicy::default(),
        },
        &mut salts,
    )
    .expect_err("reserved SD-JWT claims must fail issuance");

    assert!(
        (IdentityReason::from(err)
            == IdentityReason::from(SdJwtEnvelopeError::InvalidReservedClaimPlacement))
    );
}

#[test]
fn verify_sd_jwt_verifies_issuer_signature_and_resolves_payload() {
    let issuer = gen_ed25519();
    let disclosure = create_object_property_disclosure(
        "MDEyMzQ1Njc4OWFiY2RlZg",
        "given_name",
        claim_fixture(json!("Max")),
    )
    .expect("disclosure");
    let digest =
        digest_disclosure(disclosure.encoded(), SdJwtHashAlgorithm::Sha256).expect("digest");
    let issuer_payload = json!({
        "iss": "https://example.com/issuer",
        "vct": "urn:example:test",
        "iat": 1683000000u64,
        "_sd": [digest],
        "_sd_alg": "sha-256",
    });
    let issuer_signed_jwt = encode_signed_jwt_with_header_options(
        &issuer_payload,
        &issuer.jwk,
        &issuer.private,
        &JwtHeaderEncodeOptions::new(Some("dc+sd-jwt".to_owned())),
    )
    .expect("issuer JWT");
    let compact = serialize_sd_jwt_compact(&issuer_signed_jwt, &[disclosure.encoded().to_owned()])
        .expect("compact");

    let verified = verify_sd_jwt(
        &compact,
        &issuer.jwk,
        &issuer.public,
        &SdJwtVerificationOptions::new(VERIFY_NOW_UNIX),
    )
    .expect("verified SD-JWT");

    assert_eq!(&serde_json::to_value(verified.issuer_payload()).expect("serializable JSON fixture"), &issuer_payload);
    assert_eq!(
        serde_json::to_value(verified.resolved_payload()).expect("serializable JSON fixture"),
        json!({
            "iss": "https://example.com/issuer",
            "vct": "urn:example:test",
            "iat": 1683000000u64,
            "given_name": "Max",
        })
    );
}
