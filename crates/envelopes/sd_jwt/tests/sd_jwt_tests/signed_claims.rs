// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#[test]
fn signed_disclosure_with_short_salt_binds_the_exact_wire_spelling() {
    let issuer = gen_ed25519();
    let disclosure = bytes_to_base64url(br#"["a","membership",true]"#);
    let digest = digest_disclosure(&disclosure, SdJwtHashAlgorithm::Sha256).expect("digest");
    let payload = json!({
        "iss": "https://issuer.example",
        "iat": VERIFY_NOW_UNIX,
        "_sd": [digest],
        "_sd_alg": "sha-256"
    });
    let compact = sign_dc_sd_jwt(&issuer, &payload, &[disclosure]);
    verify_sd_jwt(
        &compact,
        &issuer.jwk,
        &issuer.public,
        &SdJwtVerificationOptions::new(VERIFY_NOW_UNIX),
    )
    .expect("signed disclosure from an external issuer");

    // Equivalent JSON still changes the bytes committed to by the issuer.
    let rewritten = bytes_to_base64url(br#"["\u0061","membership",true]"#);
    let changed = sign_dc_sd_jwt(&issuer, &payload, &[rewritten]);
    assert_eq!(
        verify_with_clock(&issuer, &changed, VERIFY_NOW_UNIX),
        SdJwtEnvelopeError::UnmatchedDisclosure
    );
}

#[test]
fn signed_type_projection_preserves_case_and_bounds() {
    let issuer = gen_ed25519();
    for count in [1, reallyme_sd_jwt::MAX_SD_JWT_VC_ALIASES] {
        let aliases: Vec<_> = (0..count)
            .map(|i| format!("urn:example:Alias:{i}"))
            .collect();
        let compact = sign_dc_sd_jwt(
            &issuer,
            &json!({"iss":"https://issuer.example","aka_vcts": aliases}),
            &[],
        );
        let verified = verify_sd_jwt(
            &compact,
            &issuer.jwk,
            &issuer.public,
            &SdJwtVerificationOptions::new(VERIFY_NOW_UNIX),
        )
        .expect("valid authenticated aliases");
        let types = verified.credential_types().expect("issuer types");
        assert_eq!(&*types.vct, "urn:example:test");
        assert!(types
            .aka_vcts
            .iter()
            .map(|name| &**name)
            .eq(aliases.iter().map(String::as_str)));
        assert!(!format!("{types:?}").contains("urn:example"));
    }
}

#[test]
fn issuance_and_verification_reject_malformed_signed_aliases() {
    let issuer = gen_ed25519();
    for aliases in [
        json!(null),
        json!([]),
        json!("urn:example:test"),
        json!([false]),
        json!(["urn:example:ok", "urn:example:test"]),
        json!([""]),
        json!(["bad name"]),
        json!([{"...":"digest"}]),
        json!([["urn:example:nested"]]),
        json!(vec![
            "urn:example:alias";
            reallyme_sd_jwt::MAX_SD_JWT_VC_ALIASES + 1
        ]),
        json!(["a".repeat(reallyme_sd_jwt::MAX_SD_JWT_EXPECTED_CLAIM_BYTES + 1)]),
    ] {
        let claims =
            json!({"iss":"https://issuer.example", "vct":"urn:example:test", "aka_vcts":aliases});
        let compact = sign_dc_sd_jwt(&issuer, &claims, &[]);
        assert!(matches!(
            verify_with_clock(&issuer, &compact, VERIFY_NOW_UNIX),
            SdJwtEnvelopeError::InvalidIssuerJwt
        ));
        let result = issue_sd_jwt(
            SdJwtIssuanceInput {
                claims: LegacyJsonValue::from_json_value(&claims),
                issuer_jwk: &issuer.jwk,
                issuer_private_key: &issuer.private,
                policy: SdJwtIssuancePolicy::default(),
            },
            &mut DeterministicSaltSource::new(),
        );
        assert!(matches!(
            result,
            Err(SdJwtEnvelopeError::InvalidIssuanceInput)
        ));
    }
}
