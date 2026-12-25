// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#[test]
fn compact_jwt_preserves_legacy_signer_input_and_wire_bytes() -> Result<(), OauthError> {
    let token = sign_compact_jwt(
        &LegacyJsonValue::from_json_value(&json!({"alg":"ES256","typ":"dpop+jwt"})),
        &LegacyJsonValue::from_json_value(&json!({"sub":"wallet"})),
        &TestSigner,
    )?;
    let (signing_input, signature) = token.signing_parts()?;
    let (protected, payload) = signing_input
        .split_once('.')
        .ok_or(OauthError::new(Reason::InvalidJson))?;
    assert_eq!(protected, "eyJhbGciOiJFUzI1NiIsInR5cCI6ImRwb3Arand0In0");
    assert_eq!(payload, "eyJzdWIiOiJ3YWxsZXQifQ");
    assert_eq!(signature, bytes_to_base64url(signing_input.as_bytes()));
    Ok(())
}

#[test]
fn compact_jwt_signing_rejects_mismatched_algorithm_and_oversized_json() {
    let header = json!({"alg": "ES384", "typ": "oauth-client-attestation-pop+jwt"});
    let result = sign_compact_jwt(
        &LegacyJsonValue::from_json_value(&header),
        &LegacyJsonValue::from_json_value(&json!({"sub": "wallet"})),
        &TestSigner,
    );
    assert_eq!(
        result.err().map(|error| error.reason()),
        Some(Reason::InvalidJson)
    );

    let header = json!({"alg": "ES256", "typ": "oauth-client-attestation-pop+jwt"});
    let limit = reallyme_openid_oauth::validation::MAX_COMPACT_JWT_BYTES;
    let result = sign_compact_jwt(
        &LegacyJsonValue::from_json_value(&header),
        &LegacyJsonValue::from_json_value(&json!({"sub": "x".repeat(limit)})),
        &TestSigner,
    );
    assert_eq!(
        result.err().map(|error| error.reason()),
        Some(Reason::InvalidString)
    );
}
