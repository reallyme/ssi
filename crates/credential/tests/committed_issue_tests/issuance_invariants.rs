// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#[test]
fn issued_credential_fails_verification_if_tampered() {
    let (issuer_public, issuer_private) = generate_keypair(CryptoAlgorithm::Ed25519).unwrap();

    let mut rng = OsSaltRng;

    let mut claims = BTreeMap::new();
    claims.insert(
        "email".into(),
        reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(
            &serde_json::json!("alice@example.com"),
        ),
    );

    let mut res = issue_credential(
        base_input(),
        &claims,
        CryptoAlgorithm::Ed25519,
        &issuer_private,
        &mut rng,
    )
    .unwrap();

    // Mutate credential AFTER signing
    res.envelope.valid_until += 1;

    let canon = canonical_credential_bytes(&res.envelope).unwrap();

    assert!(
        verify(
            CryptoAlgorithm::Ed25519,
            &issuer_public,
            &canon,
            &res.envelope.issuer_signature.raw_rs,
        )
        .is_err(),
        "signature verification must fail if envelope is modified"
    );
}

#[test]
fn issued_credential_debug_is_privacy_safe_and_owned_material_can_be_zeroized() {
    let (_issuer_public, issuer_private) = generate_keypair(CryptoAlgorithm::Ed25519).unwrap();

    let mut rng = OsSaltRng;

    let mut claims = BTreeMap::new();
    claims.insert(
        "email".into(),
        reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(
            &serde_json::json!("alice@example.com"),
        ),
    );

    let mut res = issue_credential(
        base_input(),
        &claims,
        CryptoAlgorithm::Ed25519,
        &issuer_private,
        &mut rng,
    )
    .unwrap();

    let envelope_debug = format!("{:?}", res.envelope);
    let bundle_debug = format!("{:?}", res.subject_bundle);
    assert!(!envelope_debug.contains("did:test:issuer"));
    assert!(!envelope_debug.contains("did:test:subject"));
    assert!(!envelope_debug.contains("https://example.com/status"));
    assert!(!bundle_debug.contains("alice@example.com"));

    res.envelope.zeroize();
    res.subject_bundle.zeroize();

    assert!(matches!(
        &res.envelope.issuer_identifier,
        IssuerIdentifier::Did(value) if value.is_empty()
    ));
    assert!(res.envelope.subject.credential_subject_identifier.is_none());
    assert!(res.envelope.status.status_list_url.is_empty());
    assert!(res.envelope.issuer_signature.raw_rs.is_empty());
    assert!(res.subject_bundle.holder_key.is_none());
    assert!(res.subject_bundle.envelope_hash.is_empty());
    assert!(res.subject_bundle.issuer_signature.raw_rs.is_empty());
    assert!(res.subject_bundle.claims.is_empty());
}

#[test]
fn issuance_rejects_empty_validity_window() {
    let (_issuer_public, issuer_private) = generate_keypair(CryptoAlgorithm::Ed25519).unwrap();
    let mut claims = BTreeMap::new();
    claims.insert(
        "age".into(),
        reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(
            &serde_json::json!(42),
        ),
    );
    let mut input = base_input();
    input.valid_until = input.valid_from;

    let result = issue_credential(
        input,
        &claims,
        CryptoAlgorithm::Ed25519,
        &issuer_private,
        &mut OsSaltRng,
    );

    assert!(
        ((result).err().map(IdentityReason::from)
            == Some(IdentityReason::from(
                reallyme_credential::committed::error::VcError::InvalidCredential
            )))
    );
}

#[test]
fn issuance_builds_verifiable_trees_for_non_power_of_two_claim_counts() {
    for claim_count in [1_usize, 3, 5, 6, 7] {
        let (issuer_public, issuer_private) = generate_keypair(CryptoAlgorithm::Ed25519).unwrap();
        let mut claims = BTreeMap::new();
        for index in 0..claim_count {
            claims.insert(
                format!("claim{index}"),
                reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue::from_json_value(
                    &serde_json::json!(index),
                ),
            );
        }

        let mut input = base_input();
        input.issuer_verification_key =
            ed25519_key_bytes("did:test:issuer#key-1", issuer_public.clone());
        let issued = issue_credential(
            input,
            &claims,
            CryptoAlgorithm::Ed25519,
            &issuer_private,
            &mut OsSaltRng,
        )
        .unwrap();

        assert_eq!(issued.subject_bundle.claims.len(), claim_count);
        reallyme_credential::committed::verify::verify_credential(
            &issued.envelope,
            CryptoAlgorithm::Ed25519,
            &issuer_public,
            Some(&issued.subject_bundle),
        )
        .unwrap();
    }
}
