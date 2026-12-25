// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#[test]
fn receipt_verifier_rejects_malformed_or_untrusted_x5c_headers() {
    let holder = gen_ed25519();
    let policy = receipt_policy(&holder, RECEIPT_NOW);
    let duplicate =
        bytes_to_base64url(br#"{"alg":"ES256","typ":"dc+sd-jwt","x5c":["AQ=="],"x5c":["Ag=="]}"#);
    let malformed = format!("{duplicate}.e30.signature~");
    assert_eq!(
        (verify_sd_jwt_receipt_with_x5c(&malformed, &policy, |_| Some(vec![4_u8; 65])).err())
            .map(IdentityReason::from),
        Some(IdentityReason::from(SdJwtEnvelopeError::InvalidIssuerJwt))
    );

    let header = bytes_to_base64url(br#"{"alg":"ES256","typ":"dc+sd-jwt","x5c":["AQ=="]}"#);
    let untrusted = format!("{header}.e30.signature~");
    assert_eq!(
        (verify_sd_jwt_receipt_with_x5c(&untrusted, &policy, |_| None).err())
            .map(IdentityReason::from),
        Some(IdentityReason::from(SdJwtEnvelopeError::InvalidIssuerJwt))
    );
}

#[test]
fn receipt_verifier_rejects_wrong_or_private_holder_key_and_appended_kb_jwt() {
    let issuer = gen_ed25519();
    let holder = gen_ed25519();
    let other_holder = gen_ed25519();
    let issued = issue_receipt_credential(
        &issuer,
        serde_json::to_value(&holder.jwk).expect("holder JWK JSON"),
        json!(RECEIPT_NOW),
        None,
        None,
    );
    assert_eq!(
        (verify_sd_jwt_receipt(
            &issued.compact,
            &issuer.jwk,
            &issuer.public,
            &receipt_policy(&other_holder, RECEIPT_NOW),
        )
        .err())
        .map(IdentityReason::from),
        Some(IdentityReason::from(
            SdJwtEnvelopeError::ReceiptHolderBindingMismatch
        ))
    );

    let mut private_jwk = serde_json::to_value(&holder.jwk)
        .expect("holder JWK JSON")
        .as_object()
        .expect("holder JWK object")
        .clone();
    private_jwk.insert("d".to_owned(), Value::String("secret".to_owned()));
    let private = issue_receipt_credential(
        &issuer,
        Value::Object(private_jwk),
        json!(RECEIPT_NOW),
        None,
        None,
    );
    assert_eq!(
        (verify_sd_jwt_receipt(
            &private.compact,
            &issuer.jwk,
            &issuer.public,
            &receipt_policy(&holder, RECEIPT_NOW),
        )
        .err())
        .map(IdentityReason::from),
        Some(IdentityReason::from(
            SdJwtEnvelopeError::InvalidReceiptHolderBinding
        ))
    );

    let with_kb = format!("{}invalid.invalid.invalid", issued.compact);
    assert_eq!(
        (verify_sd_jwt_receipt(
            &with_kb,
            &issuer.jwk,
            &issuer.public,
            &receipt_policy(&holder, RECEIPT_NOW),
        )
        .err())
        .map(IdentityReason::from),
        Some(IdentityReason::from(
            SdJwtEnvelopeError::UnexpectedReceiptKeyBindingJwt
        ))
    );
}

#[test]
fn receipt_verifier_rejects_stale_future_expired_and_malformed_time_claims() {
    let issuer = gen_ed25519();
    let holder = gen_ed25519();
    let holder_jwk = serde_json::to_value(&holder.jwk).expect("holder JWK JSON");
    let cases = [
        (
            issue_receipt_credential(
                &issuer,
                holder_jwk.clone(),
                json!(RECEIPT_NOW - 1_000),
                None,
                None,
            ),
            SdJwtEnvelopeError::InvalidReceiptTemporalClaim,
        ),
        (
            issue_receipt_credential(
                &issuer,
                holder_jwk.clone(),
                json!(RECEIPT_NOW + 61),
                None,
                None,
            ),
            SdJwtEnvelopeError::InvalidReceiptTemporalClaim,
        ),
        (
            issue_receipt_credential(
                &issuer,
                holder_jwk.clone(),
                json!(RECEIPT_NOW - 120),
                None,
                Some(json!(RECEIPT_NOW - 61)),
            ),
            SdJwtEnvelopeError::ReceiptExpired,
        ),
    ];
    for (issued, expected) in cases {
        assert_eq!(
            verify_sd_jwt_receipt(
                &issued.compact,
                &issuer.jwk,
                &issuer.public,
                &receipt_policy(&holder, RECEIPT_NOW),
            )
            .err(),
            Some(expected)
        );
    }

    let issued = issue_receipt_credential(&issuer, holder_jwk, json!(RECEIPT_NOW), None, None);
    let (issuer_jwt, suffix) = issued.compact.split_once('~').expect("SD-JWT separator");
    let mut malformed_payload = decode_jwt_payload(issuer_jwt);
    malformed_payload["iat"] = Value::String("not-a-numeric-date".to_owned());
    let malformed_jwt = sign_unvalidated_ed25519_jwt(&malformed_payload, &issuer, "dc+sd-jwt");
    let malformed_compact = format!("{malformed_jwt}~{suffix}");
    assert_eq!(
        (verify_sd_jwt_receipt(
            &malformed_compact,
            &issuer.jwk,
            &issuer.public,
            &receipt_policy(&holder, RECEIPT_NOW),
        )
        .err())
        .map(IdentityReason::from),
        Some(IdentityReason::from(
            SdJwtEnvelopeError::InvalidReceiptTemporalClaim
        ))
    );
}

#[test]
fn receipt_verifier_rejects_tampered_disclosure_hash() {
    let issuer = gen_ed25519();
    let holder = gen_ed25519();
    let issued = issue_receipt_credential(
        &issuer,
        serde_json::to_value(&holder.jwk).expect("holder JWK JSON"),
        json!(RECEIPT_NOW),
        None,
        None,
    );
    let tampered = serialize_sd_jwt_compact(
        &issued.issuer_signed_jwt,
        &[bytes_to_base64url(
            br#"["MDEyMzQ1Njc4OWFiY2RlZg","given_name","MALLORY"]"#,
        )],
    )
    .expect("tampered compact");
    assert_eq!(
        (verify_sd_jwt_receipt(
            &tampered,
            &issuer.jwk,
            &issuer.public,
            &receipt_policy(&holder, RECEIPT_NOW),
        )
        .err())
        .map(IdentityReason::from),
        Some(IdentityReason::from(
            SdJwtEnvelopeError::UnmatchedDisclosure
        ))
    );
}
