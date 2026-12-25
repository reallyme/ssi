// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Compatibility and invalid-input coverage for authorization JSON records.

#![allow(clippy::unwrap_used)]

use reallyme_openid_oauth::{
    AdditionalAuthorizationParameters, AttestationClientAuthentication, AttestationPopClaims,
    DpopClaims, DpopHeader, ParRequest, ParResponse, PkceChallenge,
};
use reallyme_ssi_proto::generated::legacy_oauth::{
    LegacyAdditionalAuthorizationParameters, LegacyAttestationClientAuthentication,
    LegacyAttestationPopClaims, LegacyDpopClaims, LegacyDpopHeader, LegacyParRequest,
    LegacyParResponse, LegacyPkceChallenge,
};

#[test]
fn authorization_records_preserve_existing_json_bytes() {
    let pkce = r#"{"code_challenge":"challenge","code_challenge_method":"S256"}"#;
    let wire: LegacyPkceChallenge = serde_json::from_str(pkce).unwrap();
    let model = PkceChallenge::try_from(&wire).unwrap();
    let value = LegacyPkceChallenge::from(&model);
    assert_eq!(serde_json::to_string(&value).unwrap(), pkce);
    let response =
        r#"{"request_uri":"urn:example:private-request","expires_in":18446744073709551615}"#;
    let wire: LegacyParResponse = serde_json::from_str(response).unwrap();
    let model = ParResponse::from(&wire);
    let value = LegacyParResponse::from(&model);
    assert_eq!(serde_json::to_string(&value).unwrap(), response);
    let authentication = r#"{"client_attestation":"private.attestation.jwt","client_attestation_pop":"private.proof.jwt"}"#;
    let wire: LegacyAttestationClientAuthentication = serde_json::from_str(authentication).unwrap();
    let model = AttestationClientAuthentication::from(&wire);
    let value = LegacyAttestationClientAuthentication::from(&model);
    assert_eq!(serde_json::to_string(&value).unwrap(), authentication);

    let request = r#"{"client_id":"client","response_type":"code","redirect_uri":"https://client.example","scope":"openid","state":"private state","pkce":{"code_challenge":"challenge","code_challenge_method":"S256"},"dpop_jkt":"thumbprint","authorization_details":"[]","resource":"resource","issuer_state":"issuer state","request":"request.jwt.value","attestation_client_authentication":{"client_attestation":"private.attestation.jwt","client_attestation_pop":"private.proof.jwt"},"additional_parameters":{"first":"one","last":"two"}}"#;
    let wire: LegacyParRequest = serde_json::from_str(request).unwrap();
    let model = ParRequest::try_from(&wire).unwrap();
    let value = LegacyParRequest::from(&model);
    assert_eq!(serde_json::to_string(&value).unwrap(), request);
}

#[test]
fn dpop_jwk_projection_preserves_numbers_order_and_json_admission() {
    for json in [
        r#"{"z":18446744073709551615,"a":9007199254740993,"negative":-9223372036854775808}"#,
        r#"{"nested":[null,true,false,-0.0,1.5,{"first":"one","last":"new"}]}"#,
        r#"{"kty":"EC","crv":"P-256","x":"public x","y":"public y"}"#,
        "null",
        "[]",
        "\"public string\"",
    ] {
        let jwk: reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue =
            serde_json::from_str(json).unwrap();
        let header = DpopHeader {
            typ: "dpop+jwt".to_owned(),
            alg: "ES256".to_owned(),
            jwk,
        };
        let expected = format!(
            r#"{{"typ":"dpop+jwt","alg":"ES256","jwk":{}}}"#,
            serde_json::to_string(&header.jwk).unwrap()
        );
        assert_eq!(
            serde_json::to_string(&LegacyDpopHeader::from(&header)).unwrap(),
            expected
        );
        let received = format!(r#"{{"typ":"dpop+jwt","alg":"ES256","jwk":{json}}}"#);
        let wire: LegacyDpopHeader = serde_json::from_str(&received).unwrap();
        let decoded = DpopHeader::from(&wire);
        assert_eq!(decoded, header);
        assert_eq!(
            serde_json::to_string(&LegacyDpopHeader::from(&decoded)).unwrap(),
            expected
        );
        // Generic JSON maps can sort members. Check their semantic equality
        // separately from the exact received byte order verified above.
        let mapped =
            serde_json::from_value::<LegacyDpopHeader>(serde_json::to_value(&wire).unwrap())
                .unwrap();
        assert_eq!(
            serde_json::to_value(&mapped).unwrap(),
            serde_json::to_value(&wire).unwrap()
        );
    }

    for json in [
        r#"{"typ":"dpop+jwt","alg":"ES256","jwk":{"nested":[{"last":"old","first":"one","last":"new"}]}}"#,
        r#"{"typ":"dpop+jwt","alg":"ES256"}"#,
        r#"{"typ":null,"alg":"ES256","jwk":{}}"#,
        r#"{"typ":"dpop+jwt","alg":"ES256","jwk":{},"extra":null}"#,
        r#"{"typ":"dpop+jwt","typ":"dpop+jwt","alg":"ES256","jwk":{}}"#,
        r#"{"typ":"dpop+jwt","alg":"ES256","jwk":{"private":"early","late":["partial",]}}"#,
    ] {
        assert!(serde_json::from_str::<LegacyDpopHeader>(json).is_err());
    }
}

#[test]
fn par_defaults_empty_maps_and_ordered_extensions_match_legacy_output() {
    for json in [
        r#"{"client_id":"client","response_type":"other"}"#,
        r#"{"client_id":"client","response_type":"other","additional_parameters":{}}"#,
    ] {
        let wire: LegacyParRequest = serde_json::from_str(json).unwrap();
        let model = ParRequest::try_from(&wire).unwrap();
        let value = LegacyParRequest::from(&model);
        assert_eq!(
            serde_json::to_string(&value).unwrap(),
            r#"{"client_id":"client","response_type":"other"}"#
        );
    }
    let wire: LegacyAdditionalAuthorizationParameters =
        serde_json::from_str(r#"{"last":"old","first":"one","last":"two"}"#).unwrap();
    let model = AdditionalAuthorizationParameters::from(&wire);
    let extensions = LegacyAdditionalAuthorizationParameters::from(&model);
    assert_eq!(
        serde_json::to_string(&extensions).unwrap(),
        r#"{"first":"one","last":"two"}"#
    );
    assert!(
        serde_json::from_str::<LegacyAdditionalAuthorizationParameters>(
            r#"{"first":"private","last":null}"#
        )
        .is_err()
    );
    assert!(serde_json::from_str::<LegacyParRequest>(
        r#"{"client_id":"client","response_type":"other","additional_parameters":null}"#
    )
    .is_err());
}

#[test]
fn pkce_enum_and_late_fields_retain_admission_rules() {
    for json in [
        r#"{"code_challenge":"private","code_challenge_method":null}"#,
        r#"{"code_challenge":"private","code_challenge_method":"plain"}"#,
        r#"{"code_challenge":null,"code_challenge_method":"S256"}"#,
    ] {
        if let Ok(wire) = serde_json::from_str::<LegacyPkceChallenge>(json) {
            assert!(PkceChallenge::try_from(&wire).is_err());
        }
    }
    let wire: LegacyPkceChallenge = serde_json::from_str(
        r#"{"code_challenge":"challenge","code_challenge_method":{"S256":null}}"#,
    )
    .unwrap();
    let model = PkceChallenge::try_from(&wire).unwrap();
    let legacy_enum = LegacyPkceChallenge::from(&model);
    assert_eq!(
        serde_json::to_string(&legacy_enum).unwrap(),
        r#"{"code_challenge":"challenge","code_challenge_method":"S256"}"#
    );
    assert!(serde_json::from_str::<LegacyParResponse>(
        r#"{"request_uri":"private","expires_in":-1}"#
    )
    .is_err());
    assert!(
        serde_json::from_str::<LegacyAttestationClientAuthentication>(
            r#"{"client_attestation":"private","client_attestation_pop":null}"#
        )
        .is_err()
    );
}

#[test]
fn proof_claims_keep_the_exact_signing_json() {
    let dpop = r#"{"jti":"private id","htm":"POST","htu":"https://issuer.example/token","iat":-1,"ath":"hash","nonce":"private nonce"}"#;
    let wire: LegacyDpopClaims = serde_json::from_str(dpop).unwrap();
    let model = DpopClaims::from(&wire);
    let claims = LegacyDpopClaims::from(&model);
    assert_eq!(serde_json::to_string(&claims).unwrap(), dpop);
    let attestation = r#"{"aud":"https://issuer.example","jti":"private id","iat":-1,"challenge":"private challenge"}"#;
    let wire: LegacyAttestationPopClaims = serde_json::from_str(attestation).unwrap();
    let model = AttestationPopClaims::from(&wire);
    let claims = LegacyAttestationPopClaims::from(&model);
    assert_eq!(serde_json::to_string(&claims).unwrap(), attestation);

    use reallyme_ssi_proto::generated::legacy_oauth::LegacyAttestationProfileClaims;
    let mut profile = LegacyAttestationProfileClaims::default()
        .with_aud(claims.aud.clone())
        .with_jti(claims.jti.clone())
        .with_iat(claims.iat);
    profile.challenge.clone_from(&claims.challenge);
    assert_eq!(serde_json::to_string(&profile).unwrap(), attestation);
    profile = profile.with_iss("wallet client".to_owned());
    assert_eq!(
        serde_json::to_string(&profile).unwrap(),
        r#"{"iss":"wallet client","aud":"https://issuer.example","jti":"private id","iat":-1,"challenge":"private challenge"}"#
    );
}
