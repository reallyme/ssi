// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used, clippy::unwrap_used)]
#![allow(missing_docs)]

use reallyme_codec::base64url::bytes_to_base64url;
use reallyme_cose::{
    cose_sign1_with_options, cose_verify1, CoseSign1EncodeOptions, CoseSignatureAlgorithm, CoseType,
};
use reallyme_credential_status::{
    build_token_status_list_payload, issue_token_status_list_jwt, pack_token_status_values,
    verify_token_status_list_jwt, TokenStatusBits, TokenStatusListClaims, TokenStatusListError,
    TokenStatusListFreshnessPolicy, TokenStatusListInvalidReason, TokenStatusListProfile,
    TokenStatusValue,
};
use reallyme_crypto::{
    core::Algorithm,
    dispatch::generate_keypair,
    jwk::{Jwk, OkpJwk},
    signer::DispatchSigner,
};
use reallyme_jose::jwt::{encode_signed_jwt_with_header_options, JwtHeaderEncodeOptions};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;
use std::io::Write;

fn issuer_jwk(public_key: &[u8]) -> Jwk {
    Jwk::Okp(OkpJwk {
        kty: "OKP".to_owned(),
        crv: "Ed25519".to_owned(),
        x: bytes_to_base64url(public_key),
        alg: Some("EdDSA".to_owned()),
        use_: Some("sig".to_owned()),
        kid: Some("status-list-key-1".to_owned()),
    })
}

fn claims() -> TokenStatusListClaims {
    TokenStatusListClaims {
        profile: TokenStatusListProfile::IetfDraft21,
        sub: "https://issuer.example/status/1".to_owned(),
        iat: 1_800_000_000,
        exp: Some(1_800_003_600),
        ttl: Some(300),
        status_list: build_token_status_list_payload(
            &[1, 2, 3, 0, 2, 1],
            TokenStatusBits::Two,
            Some("https://issuer.example/status".to_owned()),
        )
        .expect("valid fixture"),
    }
}

#[test]
fn packs_values_least_significant_bit_first() {
    let packed =
        pack_token_status_values(&[1, 2, 3, 0], TokenStatusBits::Two).expect("valid values");
    assert_eq!(packed, vec![0x39]);
}

#[test]
fn rejects_value_that_exceeds_bit_width() {
    let error = pack_token_status_values(&[2], TokenStatusBits::One)
        .expect_err("one bit cannot encode status two");
    assert_eq!(
        IdentityReason::from(error),
        IdentityReason::from(TokenStatusListError::InvalidInput(
            TokenStatusListInvalidReason::StatusValueOutOfRange
        ))
    );
}

#[test]
fn jwt_round_trip_authenticates_type_claims_and_compressed_bytes() {
    let (public_key, private_key) =
        generate_keypair(Algorithm::Ed25519).expect("fixture key generation");
    let jwk = issuer_jwk(&public_key);
    let token =
        issue_token_status_list_jwt(&claims(), &jwk, &private_key).expect("profile JWT must issue");

    let verified = verify_token_status_list_jwt(
        &token,
        &jwk,
        &public_key,
        "https://issuer.example/status/1",
        1_800_000_100,
        TokenStatusListFreshnessPolicy::default(),
    )
    .expect("profile JWT must verify");
    assert_eq!(verified.packed_statuses(), [0x39, 0x06]);
    assert_eq!(verified.claims().sub, "https://issuer.example/status/1");
}

#[test]
fn jwt_provider_signer_round_trip_keeps_private_key_out_of_profile_api() {
    let (public_key, private_key) =
        generate_keypair(Algorithm::Ed25519).expect("fixture key generation");
    let jwk = issuer_jwk(&public_key);
    let signer = DispatchSigner::new(Algorithm::Ed25519, private_key).unwrap();
    let token = reallyme_credential_status::issue_token_status_list_jwt_with_signer(
        &claims(),
        &jwk,
        &signer,
    )
    .expect("provider-signed JWT must issue");

    verify_token_status_list_jwt(
        &token,
        &jwk,
        &public_key,
        "https://issuer.example/status/1",
        1_800_000_100,
        TokenStatusListFreshnessPolicy::default(),
    )
    .expect("provider-signed JWT must verify");
}

#[test]
fn verifier_rejects_wrong_typ_even_with_valid_signature() {
    let (public_key, private_key) =
        generate_keypair(Algorithm::Ed25519).expect("fixture key generation");
    let jwk = issuer_jwk(&public_key);
    let token = encode_signed_jwt_with_header_options(
        &reallyme_ssi_proto::generated::legacy_token_status::LegacyTokenStatusListClaims::from(
            &claims(),
        ),
        &jwk,
        &private_key,
        &JwtHeaderEncodeOptions::jwt(),
    )
    .expect("fixture JWT");

    let error = verify_token_status_list_jwt(
        &token,
        &jwk,
        &public_key,
        "https://issuer.example/status/1",
        1_800_000_100,
        TokenStatusListFreshnessPolicy::default(),
    )
    .expect_err("wrong typ must fail closed");
    assert_eq!(
        IdentityReason::from(error),
        IdentityReason::from(TokenStatusListError::Authentication)
    );
}

#[test]
fn jwt_verifier_accepts_additional_authenticated_claims() {
    let (public_key, private_key) =
        generate_keypair(Algorithm::Ed25519).expect("fixture key generation");
    let jwk = issuer_jwk(&public_key);
    let mut extended = serde_json::to_value(
        reallyme_ssi_proto::generated::legacy_token_status::LegacyTokenStatusListClaims::from(
            &claims(),
        ),
    )
    .expect("claims must serialize");
    extended
        .as_object_mut()
        .expect("fixture is an object")
        .insert("profile_extension".to_owned(), serde_json::json!(true));
    let token = encode_signed_jwt_with_header_options(
        &extended,
        &jwk,
        &private_key,
        &JwtHeaderEncodeOptions::new(Some("statuslist+jwt".to_owned())),
    )
    .expect("extended fixture must sign");

    verify_token_status_list_jwt(
        &token,
        &jwk,
        &public_key,
        "https://issuer.example/status/1",
        1_800_000_100,
        TokenStatusListFreshnessPolicy::default(),
    )
    .expect("draft permits additional JWT claims");
}

#[test]
fn verifier_rejects_expired_token() {
    let (public_key, private_key) =
        generate_keypair(Algorithm::Ed25519).expect("fixture key generation");
    let jwk = issuer_jwk(&public_key);
    let token =
        issue_token_status_list_jwt(&claims(), &jwk, &private_key).expect("profile JWT must issue");

    let error = verify_token_status_list_jwt(
        &token,
        &jwk,
        &public_key,
        "https://issuer.example/status/1",
        1_800_003_600,
        TokenStatusListFreshnessPolicy::default(),
    )
    .expect_err("expiration boundary must fail closed");
    assert_eq!(
        IdentityReason::from(error),
        IdentityReason::from(TokenStatusListError::Expired)
    );
}

#[test]
fn verifier_rejects_exp_at_the_exact_boundary_without_a_ttl_shortcut() {
    let mut expiring = claims();
    expiring.ttl = None;
    expiring.exp = Some(expiring.iat + 600);

    assert_eq!(
        IdentityReason::from(
            verify_jwt_at(
                &expiring,
                expiring.exp.expect("fixture expiration"),
                TokenStatusListFreshnessPolicy {
                    max_age_secs: 3_600
                },
            )
            .unwrap_err()
        ),
        IdentityReason::from(TokenStatusListError::Expired)
    );
}

#[test]
fn verifier_rejects_a_future_issued_at_even_when_expiration_is_future() {
    let mut future = claims();
    future.iat = 1_800_001_000;
    future.exp = Some(1_800_002_000);
    future.ttl = None;

    assert_eq!(
        IdentityReason::from(
            verify_jwt_at(
                &future,
                1_800_000_999,
                TokenStatusListFreshnessPolicy {
                    max_age_secs: 3_600
                },
            )
            .unwrap_err()
        ),
        IdentityReason::from(TokenStatusListError::NotYetValid)
    );
}

#[test]
fn draft_21_compression_vector_matches_exactly() {
    let statuses = [1, 0, 0, 1, 1, 1, 0, 1, 1, 1, 0, 0, 0, 1, 0, 1];
    let payload = build_token_status_list_payload(&statuses, TokenStatusBits::One, None)
        .expect("draft vector must encode");
    assert_eq!(payload.lst, "eNrbuRgAAhcBXQ");
}

#[test]
fn supports_full_capacity_one_bit_revocation_list() {
    let values = vec![0_u8; 1_048_576];
    let payload = build_token_status_list_payload(&values, TokenStatusBits::One, None)
        .expect("full-capacity revocation list must encode within bounds");
    assert_eq!(payload.bits, 1);
    assert!(!payload.lst.is_empty());
}

#[test]
fn verifier_enforces_exact_subject_uri_binding() {
    let (public_key, private_key) =
        generate_keypair(Algorithm::Ed25519).expect("fixture key generation");
    let jwk = issuer_jwk(&public_key);
    let token =
        issue_token_status_list_jwt(&claims(), &jwk, &private_key).expect("profile JWT must issue");

    let error = verify_token_status_list_jwt(
        &token,
        &jwk,
        &public_key,
        "https://issuer.example/status/other",
        1_800_000_100,
        TokenStatusListFreshnessPolicy::default(),
    )
    .expect_err("subject mismatch must fail closed");
    assert_eq!(
        IdentityReason::from(error),
        IdentityReason::from(TokenStatusListError::SubjectMismatch)
    );
}

#[test]
fn cwt_round_trip_uses_tagged_sign1_and_authenticated_type() {
    let (public_key, private_key) =
        generate_keypair(Algorithm::Ed25519).expect("fixture key generation");
    let cwt = reallyme_credential_status::issue_token_status_list_cwt(
        &claims(),
        CoseSignatureAlgorithm::Ed25519,
        &private_key,
        Some(b"status-list-key-1"),
    )
    .expect("profile CWT must issue");

    let verified = reallyme_credential_status::verify_token_status_list_cwt(
        &cwt,
        CoseSignatureAlgorithm::Ed25519,
        |algorithm, kid| {
            (algorithm == reallyme_cose::Algorithm::Ed25519 && kid == b"status-list-key-1")
                .then(|| public_key.clone())
        },
        "https://issuer.example/status/1",
        1_800_000_100,
        TokenStatusListFreshnessPolicy::default(),
    )
    .expect("profile CWT must verify");

    assert_eq!(verified.packed_statuses(), [0x39, 0x06]);
    assert_eq!(verified.claims(), &claims());
}

#[test]
fn p256_cwt_round_trip_uses_cose_signature_encoding() {
    let (public_key, private_key) =
        generate_keypair(Algorithm::P256).expect("fixture key generation");
    let cwt = reallyme_credential_status::issue_token_status_list_cwt(
        &claims(),
        CoseSignatureAlgorithm::Es256,
        &private_key,
        Some(b"p256-status-key"),
    )
    .expect("P-256 profile CWT must issue");

    reallyme_credential_status::verify_token_status_list_cwt(
        &cwt,
        CoseSignatureAlgorithm::Es256,
        |algorithm, kid| {
            (algorithm == reallyme_cose::Algorithm::P256 && kid == b"p256-status-key")
                .then(|| public_key.clone())
        },
        "https://issuer.example/status/1",
        1_800_000_100,
        TokenStatusListFreshnessPolicy::default(),
    )
    .expect("P-256 COSE signature must verify");
}

#[test]
fn modern_cwt_registrations_preserve_primitive_resolver_arguments() {
    for (primitive, registration) in [
        (Algorithm::P384, CoseSignatureAlgorithm::Esp384),
        (Algorithm::P521, CoseSignatureAlgorithm::Esp512),
    ] {
        let (public_key, private_key) = generate_keypair(primitive).unwrap();
        let cwt = reallyme_credential_status::issue_token_status_list_cwt(
            &claims(),
            registration,
            &private_key,
            Some(b"modern-status-key"),
        )
        .unwrap();
        let calls = std::cell::Cell::new(0_usize);
        let verified = reallyme_credential_status::verify_token_status_list_cwt(
            &cwt,
            registration,
            |algorithm, kid| {
                calls.set(calls.get().checked_add(1).unwrap());
                assert_eq!(algorithm, primitive);
                assert_eq!(kid, b"modern-status-key");
                Some(public_key.clone())
            },
            "https://issuer.example/status/1",
            1_800_000_100,
            TokenStatusListFreshnessPolicy::default(),
        )
        .unwrap();
        assert_eq!(verified.claims(), &claims());
        assert_eq!(calls.get(), 1);
    }
}

#[test]
fn curve_dependent_cwt_registrations_do_not_invoke_primitive_resolvers() {
    for (registration, curve, primitive, original) in [
        (
            CoseSignatureAlgorithm::Es384,
            reallyme_cose::iso18013::Iso18013SignatureCurve::P384,
            Algorithm::P384,
            include_bytes!("fixtures/certificate-cwt/384-index-active.cwt").as_slice(),
        ),
        (
            CoseSignatureAlgorithm::Es512,
            reallyme_cose::iso18013::Iso18013SignatureCurve::P521,
            Algorithm::P521,
            include_bytes!("fixtures/certificate-cwt/521-index-active.cwt").as_slice(),
        ),
    ] {
        // Remove only the certificate header and re-sign with the fixture's
        // public test scalar. The raw-key profile then reaches the algorithm
        // gate instead of rejecting a prohibited embedded certificate first.
        use ciborium::value::Value;
        let mut envelope: Value = ciborium::de::from_reader(original).unwrap();
        let fields = envelope.as_tag_mut().unwrap().1.as_array_mut().unwrap();
        let mut headers: Value =
            ciborium::de::from_reader(fields.first().unwrap().as_bytes().unwrap().as_slice())
                .unwrap();
        headers
            .as_map_mut()
            .unwrap()
            .retain(|(key, _)| *key != Value::Integer(33.into()));
        let mut protected = zeroize::Zeroizing::new(Vec::new());
        ciborium::ser::into_writer(&headers, &mut *protected).unwrap();
        let structure = reallyme_cose::sign1::build_sign1_signature_structure(
            &protected,
            &[],
            fields.get(2).unwrap().as_bytes().unwrap(),
            4096,
        )
        .unwrap();
        let mut scalar = zeroize::Zeroizing::new(vec![
            0;
            curve
                .signature_length()
                .unwrap()
                .checked_div(2)
                .unwrap()
        ]);
        *scalar.last_mut().unwrap() = 2;
        let (public, private) =
            reallyme_crypto::dispatch::derive_keypair(primitive, &scalar).unwrap();
        let signature = zeroize::Zeroizing::new(
            reallyme_crypto::dispatch::sign(primitive, &private, &structure).unwrap(),
        );
        reallyme_crypto::dispatch::verify(primitive, &public, &structure, &signature).unwrap();
        let signature = reallyme_cose::containers::signature_to_cose(
            curve,
            reallyme_cose::containers::SignatureEncoding::EcdsaDer,
            &signature,
        )
        .unwrap();
        *fields.first_mut().unwrap() = Value::Bytes(protected.to_vec());
        *fields.get_mut(3).unwrap() = Value::Bytes(signature.to_vec());
        let mut cwt = zeroize::Zeroizing::new(Vec::new());
        ciborium::ser::into_writer(&envelope, &mut *cwt).unwrap();
        let calls = std::cell::Cell::new(0_usize);
        let failure = reallyme_credential_status::verify_token_status_list_cwt(
            &cwt,
            registration,
            |_, _| {
                calls.set(calls.get().checked_add(1).unwrap());
                None
            },
            "https://status.example.test/list",
            1_700_000_002,
            TokenStatusListFreshnessPolicy::default(),
        )
        .unwrap_err();
        use reallyme_ssi_proto::upstream_failure::{StackErrorSource, UpstreamFailure};
        assert_eq!(
            failure.upstream_failure(),
            Some(UpstreamFailure::cose(
                reallyme_cose::CoseError::UnsupportedAlgorithm.reason(),
                TokenStatusListError::Authentication.into(),
            ))
        );
        assert_eq!(calls.get(), 0);
    }
}

#[test]
fn cwt_verifier_rejects_wrong_authenticated_type() {
    let (public_key, private_key) =
        generate_keypair(Algorithm::Ed25519).expect("fixture key generation");
    let valid = reallyme_credential_status::issue_token_status_list_cwt(
        &claims(),
        CoseSignatureAlgorithm::Ed25519,
        &private_key,
        None,
    )
    .expect("profile CWT must issue");
    let payload = cose_verify1(&valid, |_, _| Some(public_key.clone()))
        .expect("fixture payload must authenticate");
    let wrong_type = cose_sign1_with_options(
        reallyme_cose::Algorithm::Ed25519,
        &payload,
        &private_key,
        None,
        CoseSign1EncodeOptions::tagged().with_protected_type(CoseType::MediaType(
            "application/other+cwt".to_owned().into(),
        )),
    )
    .expect("wrong-type fixture must sign");

    let error = reallyme_credential_status::verify_token_status_list_cwt(
        &wrong_type,
        CoseSignatureAlgorithm::Ed25519,
        |_, _| Some(public_key.clone()),
        "https://issuer.example/status/1",
        1_800_000_100,
        TokenStatusListFreshnessPolicy::default(),
    )
    .expect_err("wrong authenticated type must fail closed");
    assert_eq!(
        IdentityReason::from(error),
        IdentityReason::from(TokenStatusListError::Authentication)
    );
}

#[test]
fn cwt_verifier_rejects_untagged_sign1() {
    let (public_key, private_key) =
        generate_keypair(Algorithm::Ed25519).expect("fixture key generation");
    let valid = reallyme_credential_status::issue_token_status_list_cwt(
        &claims(),
        CoseSignatureAlgorithm::Ed25519,
        &private_key,
        None,
    )
    .expect("profile CWT must issue");
    let payload = cose_verify1(&valid, |_, _| Some(public_key.clone()))
        .expect("fixture payload must authenticate");
    let untagged = cose_sign1_with_options(
        reallyme_cose::Algorithm::Ed25519,
        &payload,
        &private_key,
        None,
        CoseSign1EncodeOptions::new().with_protected_type(CoseType::MediaType(
            "application/statuslist+cwt".to_owned().into(),
        )),
    )
    .expect("untagged fixture must sign");

    let error = reallyme_credential_status::verify_token_status_list_cwt(
        &untagged,
        CoseSignatureAlgorithm::Ed25519,
        |_, _| Some(public_key.clone()),
        "https://issuer.example/status/1",
        1_800_000_100,
        TokenStatusListFreshnessPolicy::default(),
    )
    .expect_err("missing outer tag must fail closed");
    assert_eq!(
        IdentityReason::from(error),
        IdentityReason::from(TokenStatusListError::Authentication)
    );
}

#[test]
fn issuer_rejects_malformed_compressed_status_bytes() {
    let (public_key, private_key) =
        generate_keypair(Algorithm::Ed25519).expect("fixture key generation");
    let jwk = issuer_jwk(&public_key);
    let mut invalid = claims();
    invalid.status_list.lst = bytes_to_base64url(b"not-zlib");

    let error = issue_token_status_list_jwt(&invalid, &jwk, &private_key)
        .expect_err("issuer must reject malformed compression");
    assert_eq!(
        IdentityReason::from(error),
        IdentityReason::from(TokenStatusListError::InvalidInput(
            TokenStatusListInvalidReason::InvalidCompressedList
        ))
    );
}

#[test]
fn verifier_rejects_a_one_bit_list_above_the_entry_limit() {
    let (public_key, private_key) =
        generate_keypair(Algorithm::Ed25519).expect("fixture key generation");
    let jwk = issuer_jwk(&public_key);
    let mut oversized = claims();
    oversized.status_list.bits = 1;
    let packed = vec![0_u8; 131_073];
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    encoder.write_all(&packed).expect("fixture compression");
    let compressed = encoder.finish().expect("fixture compression completion");
    oversized.status_list.lst = bytes_to_base64url(&compressed);
    let token = encode_signed_jwt_with_header_options(
        &reallyme_ssi_proto::generated::legacy_token_status::LegacyTokenStatusListClaims::from(
            &oversized,
        ),
        &jwk,
        &private_key,
        &JwtHeaderEncodeOptions::new(Some("statuslist+jwt".to_owned())),
    )
    .expect("oversized authenticated fixture must sign");

    let error = verify_token_status_list_jwt(
        &token,
        &jwk,
        &public_key,
        "https://issuer.example/status/1",
        1_800_000_100,
        TokenStatusListFreshnessPolicy::default(),
    )
    .expect_err("logical entry count above the profile limit must fail closed");
    assert_eq!(
        IdentityReason::from(error),
        IdentityReason::from(TokenStatusListError::InvalidInput(
            TokenStatusListInvalidReason::InvalidCompressedList
        ))
    );
}

fn open_ended_claims(ttl: Option<u64>) -> TokenStatusListClaims {
    let mut claims = claims();
    claims.exp = None;
    claims.ttl = ttl;
    claims
}

fn verify_jwt_at(
    claims: &TokenStatusListClaims,
    now: u64,
    freshness: TokenStatusListFreshnessPolicy,
) -> Result<reallyme_credential_status::VerifiedTokenStatusList, TokenStatusListError> {
    let (public_key, private_key) =
        generate_keypair(Algorithm::Ed25519).expect("fixture key generation");
    let jwk = issuer_jwk(&public_key);
    let token = issue_token_status_list_jwt(claims, &jwk, &private_key).expect("JWT must issue");
    verify_token_status_list_jwt(
        &token,
        &jwk,
        &public_key,
        "https://issuer.example/status/1",
        now,
        freshness,
    )
}

#[test]
fn list_without_exp_is_bounded_by_local_max_age() {
    let claims = open_ended_claims(None);
    let policy = TokenStatusListFreshnessPolicy { max_age_secs: 600 };

    assert!(verify_jwt_at(&claims, claims.iat + 599, policy).is_ok());
    assert_eq!(
        IdentityReason::from(verify_jwt_at(&claims, claims.iat + 600, policy).unwrap_err()),
        IdentityReason::from(TokenStatusListError::Expired)
    );
    assert_eq!(
        IdentityReason::from(
            verify_jwt_at(
                &claims,
                claims.iat + reallyme_credential_status::DEFAULT_TOKEN_STATUS_LIST_MAX_AGE_SECS,
                TokenStatusListFreshnessPolicy::default(),
            )
            .unwrap_err()
        ),
        IdentityReason::from(TokenStatusListError::Expired)
    );
}

#[test]
fn shorter_ttl_tightens_freshness_window() {
    let claims = open_ended_claims(Some(120));
    let policy = TokenStatusListFreshnessPolicy { max_age_secs: 600 };

    assert!(verify_jwt_at(&claims, claims.iat + 119, policy).is_ok());
    assert_eq!(
        IdentityReason::from(verify_jwt_at(&claims, claims.iat + 120, policy).unwrap_err()),
        IdentityReason::from(TokenStatusListError::Expired)
    );
}

#[test]
fn longer_ttl_does_not_extend_local_ceiling() {
    let claims = open_ended_claims(Some(10_000));
    let policy = TokenStatusListFreshnessPolicy { max_age_secs: 600 };

    assert_eq!(
        IdentityReason::from(verify_jwt_at(&claims, claims.iat + 600, policy).unwrap_err()),
        IdentityReason::from(TokenStatusListError::Expired)
    );
}

#[test]
fn zero_freshness_ceiling_is_rejected() {
    let claims = open_ended_claims(None);

    assert_eq!(
        IdentityReason::from(
            verify_jwt_at(
                &claims,
                claims.iat,
                TokenStatusListFreshnessPolicy { max_age_secs: 0 },
            )
            .unwrap_err()
        ),
        IdentityReason::from(TokenStatusListError::InvalidInput(
            TokenStatusListInvalidReason::InvalidTimeClaims
        ))
    );
}

#[test]
fn cwt_list_without_exp_is_bounded_by_local_max_age() {
    let claims = open_ended_claims(None);
    let (public_key, private_key) =
        generate_keypair(Algorithm::Ed25519).expect("fixture key generation");
    let cwt = reallyme_credential_status::issue_token_status_list_cwt(
        &claims,
        CoseSignatureAlgorithm::Ed25519,
        &private_key,
        Some(b"status-list-key-1"),
    )
    .expect("profile CWT must issue");
    let verify = |now: u64| {
        reallyme_credential_status::verify_token_status_list_cwt(
            &cwt,
            CoseSignatureAlgorithm::Ed25519,
            |_, _| Some(public_key.clone()),
            "https://issuer.example/status/1",
            now,
            TokenStatusListFreshnessPolicy { max_age_secs: 600 },
        )
    };

    assert!(verify(claims.iat + 599).is_ok());
    assert_eq!(
        IdentityReason::from(verify(claims.iat + 600).unwrap_err()),
        IdentityReason::from(TokenStatusListError::Expired)
    );
}

#[test]
fn verified_list_reads_status_with_signed_bit_width() {
    let verified = verify_jwt_at(
        &claims(),
        1_800_000_100,
        TokenStatusListFreshnessPolicy::default(),
    )
    .expect("fixture must verify");

    assert_eq!(verified.status(0), Ok(TokenStatusValue::Invalid));
    assert_eq!(verified.status(1), Ok(TokenStatusValue::Suspended));
    assert_eq!(
        (verified.status(2)).err().map(IdentityReason::from),
        Some(IdentityReason::from(TokenStatusListError::InvalidInput(
            TokenStatusListInvalidReason::UnsupportedStatusValue
        )))
    );
    assert_eq!(verified.status(3), Ok(TokenStatusValue::Valid));
    assert_eq!(
        IdentityReason::from(verified.status(8).unwrap_err()),
        IdentityReason::from(TokenStatusListError::InvalidInput(
            TokenStatusListInvalidReason::InvalidIndex
        ))
    );
    assert_eq!(
        IdentityReason::from(verified.status(usize::MAX).unwrap_err()),
        IdentityReason::from(TokenStatusListError::InvalidInput(
            TokenStatusListInvalidReason::InvalidIndex
        ))
    );
}

#[test]
fn malformed_cwt_retains_the_cose_domain() {
    use reallyme_credential_status::verify_token_status_list_cwt;
    use reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError;
    use reallyme_ssi_proto::upstream_failure::{CoseErrorReason, UpstreamFailure};

    let error = verify_token_status_list_cwt(
        &[],
        CoseSignatureAlgorithm::Es256,
        |_, _| None,
        "https://issuer.example/status/1",
        1_800_000_000,
        TokenStatusListFreshnessPolicy::default(),
    )
    .err()
    .unwrap();
    let expected: IdentityStackError = UpstreamFailure::cose(
        CoseErrorReason::COSE_ERROR_REASON_COMMON_CBOR,
        IdentityReason::from(TokenStatusListError::Authentication),
    )
    .into();
    assert_eq!(IdentityStackError::from(error), expected);
}
