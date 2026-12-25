// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#[test]
fn jws_json_transport_preserves_opaque_members_before_verification() {
    // Transport projection must not replace the selected verifier with a
    // stricter codec or normalize the signed member text.
    let input = json!({
        "protected": "e30.extra",
        "payload": "e30",
        "signature": "A",
        "header": { "kb_jwt": "a..c" },
    });
    let parsed = parse_sd_jwt_json_serialization(&input.to_string())
        .expect("opaque transport remains independent of authentication");
    assert_eq!(parsed.entries[0].issuer_signed_jwt(), "e30.extra.e30.A");
    assert_eq!(parsed.entries[0].key_binding_jwt(), Some("a..c"));
}

#[test]
fn jws_json_serialization_keeps_sd_parameters_on_the_first_signature() {
    let input = json!({
        "payload": "e30",
        "signatures": [
            {
                "protected": "e30",
                "signature": "AA",
                "header": { "kid": "issuer-key-1" }
            },
            {
                "protected": "e30",
                "signature": "AA",
                "header": {
                    "kid": "issuer-key-2",
                    "disclosures": []
                }
            }
        ]
    });

    assert_eq!(
        (parse_sd_jwt_json_serialization(&input.to_string()).err()).map(IdentityReason::from),
        Some(IdentityReason::from(
            SdJwtEnvelopeError::InvalidJsonSerialization
        ))
    );
}

#[test]
fn issue_sd_jwt_vc_media_types_require_vct() {
    let issuer = gen_ed25519();

    for issuer_type in [
        SdJwtIssuerType::DigitalCredentialSdJwt,
        SdJwtIssuerType::VerifiableCredentialSdJwt,
    ] {
        let mut salts = DeterministicSaltSource::new();
        let error = issue_sd_jwt(
            SdJwtIssuanceInput {
                claims: LegacyJsonValue::from_json_value(&json!({
                    "iss": "https://example.com/issuer",
                    "given_name": "Max",
                })),
                issuer_jwk: &issuer.jwk,
                issuer_private_key: &issuer.private,
                policy: SdJwtIssuancePolicy {
                    issuer_type,
                    ..SdJwtIssuancePolicy::default()
                },
            },
            &mut salts,
        )
        .expect_err("SD-JWT VC issuance without vct must fail");

        assert_eq!(
            IdentityReason::from(error),
            IdentityReason::from(SdJwtEnvelopeError::InvalidIssuanceInput)
        );
    }
}

#[test]
fn disclosure_rejects_duplicate_nested_names_after_unescaping() {
    let encoded =
        bytes_to_base64url(br#"["abcdefghijklmnopqrstuv","address",{"city":"A","\u0063ity":"B"}]"#);
    assert!(matches!(
        decode_disclosure(&encoded),
        Err(SdJwtEnvelopeError::Serialization)
    ));
}
