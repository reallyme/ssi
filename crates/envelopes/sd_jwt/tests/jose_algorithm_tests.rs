// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(any(feature = "native", feature = "wasm"))]
#![allow(clippy::expect_used)]

//! SD-JWT credential and presentation coverage for JOSE 0.8.1 signing algorithms.

use reallyme_codec::base64url::bytes_to_base64url;
use reallyme_crypto::{
    core::Algorithm,
    dispatch::{generate_keypair, sign},
    jwk::{
        ed25519_public_key_to_jwk, p256_public_key_to_jwk, secp256k1_public_key_to_jwk, AkpJwk,
        Jwk, JwkOptions,
    },
    signer::DispatchSigner,
};
use reallyme_jose::jwt::algorithm_from_jwt_alg;
use reallyme_sd_jwt::{
    build_key_binding_jwt_with_signer, issue_sd_jwt, serialize_sd_jwt_kb_compact, verify_sd_jwt,
    verify_sd_jwt_credential_with_x5c_jwk, verify_sd_jwt_receipt,
    verify_sd_jwt_receipt_with_x5c_jwk, KeyBindingJwtSignerOptions, KeyBindingVerificationOptions,
    SdJwtCredentialVerificationPolicy, SdJwtEnvelopeError, SdJwtIssuanceInput, SdJwtIssuancePolicy,
    SdJwtReceiptVerificationPolicy, SdJwtVerificationOptions, SecureRandomSaltSource,
};
use reallyme_ssi_proto::generated::json::JsonValue;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use serde_json::json;

const NOW: u64 = 1_800_000_000;
const ISSUER: &str = "https://issuer.example";
const VCT: &str = "urn:example:credential";
const AUDIENCE: &str = "https://verifier.example";
const NONCE: &str = "algorithm-coverage";

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn classical_jose_algorithms_issue_and_present_sd_jwt() {
    for name in ["EdDSA", "ES256", "ES256K"] {
        check_algorithm(name);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn ml_dsa_jose_algorithms_issue_and_present_sd_jwt() {
    for name in ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] {
        check_algorithm(name);
    }
}

// Separate the parameter sets so each failure identifies its suite and the
// native test runner can distribute the expensive signing operations.
macro_rules! slh_dsa_tests {
    ($($test:ident => $suite:literal),+ $(,)?) => {
        $(
            #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
            #[cfg_attr(not(target_arch = "wasm32"), test)]
            fn $test() {
                check_algorithm($suite);
            }
        )+
    };
}

slh_dsa_tests! {
    sha2_128s => "SLH-DSA-SHA2-128s",
    sha2_128f => "SLH-DSA-SHA2-128f",
    sha2_192s => "SLH-DSA-SHA2-192s",
    sha2_192f => "SLH-DSA-SHA2-192f",
    sha2_256s => "SLH-DSA-SHA2-256s",
    sha2_256f => "SLH-DSA-SHA2-256f",
    shake_128s => "SLH-DSA-SHAKE-128s",
    shake_128f => "SLH-DSA-SHAKE-128f",
    shake_192s => "SLH-DSA-SHAKE-192s",
    shake_192f => "SLH-DSA-SHAKE-192f",
    shake_256s => "SLH-DSA-SHAKE-256s",
    shake_256f => "SLH-DSA-SHAKE-256f",
}

fn check_algorithm(name: &str) {
    let algorithm = algorithm_from_jwt_alg(name).expect("JOSE signing algorithm");
    let (issuer_public, issuer_private) = generate_keypair(algorithm).expect("issuer keypair");
    let (holder_public, holder_private) = generate_keypair(algorithm).expect("holder keypair");
    let issuer = public_jwk(algorithm, name, &issuer_public);
    let holder = public_jwk(algorithm, name, &holder_public);
    let issuer_public = issuer.public_key_bytes().expect("canonical issuer key");
    let holder_public = holder.public_key_bytes().expect("canonical holder key");
    let issued = issue_sd_jwt(
        SdJwtIssuanceInput {
            claims: serde_json::from_value::<JsonValue>(json!({
                "iss": ISSUER,
                "vct": VCT,
                "iat": NOW,
                "cnf": {"jwk": holder},
                "example": "authenticated disclosure",
            }))
            .expect("valid JSON fixture"),
            issuer_jwk: &issuer,
            issuer_private_key: &issuer_private,
            policy: SdJwtIssuancePolicy::default(),
        },
        &mut SecureRandomSaltSource::new(),
    )
    .expect("credential issuance");
    let receipt_policy =
        SdJwtReceiptVerificationPolicy::new(ISSUER, VCT, &holder, &holder_public, NOW, 300);
    verify_sd_jwt_receipt(&issued.compact, &issuer, &issuer_public, &receipt_policy)
        .expect("issuance receipt");

    let holder_signer =
        DispatchSigner::new(algorithm, holder_private.to_vec()).expect("supported signer");
    let proof = build_key_binding_jwt_with_signer(
        &issued.issuer_signed_jwt,
        &issued.disclosures,
        &KeyBindingJwtSignerOptions {
            holder_jwk: &holder,
            holder_signer: &holder_signer,
            audience: AUDIENCE,
            nonce: NONCE,
            issued_at_unix: NOW,
        },
    )
    .expect("provider-backed holder proof");
    let presentation =
        serialize_sd_jwt_kb_compact(&issued.issuer_signed_jwt, &issued.disclosures, &proof)
            .expect("bound compact presentation");
    let mut options = SdJwtVerificationOptions::new(NOW);
    options.require_key_binding = true;
    options.key_binding = Some(KeyBindingVerificationOptions {
        holder_jwk: &holder,
        holder_public_key: &holder_public,
        expected_audience: AUDIENCE,
        expected_nonce: NONCE,
        now_unix: NOW,
        max_future_iat_skew_seconds: 0,
        max_iat_age_seconds: 300,
    });
    let verified = verify_sd_jwt(&presentation, &issuer, &issuer_public, &options)
        .expect("valid presentation");
    assert_eq!(
        serde_json::to_value(verified.resolved_payload())
            .expect("serializable JSON fixture")
            .get("example"),
        Some(&json!("authenticated disclosure"))
    );
    assert!(verified.key_binding_payload().is_some());
    let mut wrong_transaction = options.key_binding.expect("holder policy");
    wrong_transaction.expected_nonce = "different-transaction";
    options.key_binding = Some(wrong_transaction);
    assert!(matches!(
        verify_sd_jwt(&presentation, &issuer, &issuer_public, &options),
        Err(SdJwtEnvelopeError::InvalidKeyBindingJwt)
    ));

    let compact = bind_certificate_header(
        &issued.issuer_signed_jwt,
        &issued.disclosures,
        algorithm,
        name,
        &issuer_private,
    );
    // SSI delegates path validation to the resolver. This test isolates the
    // contract by returning a JWK only for the expected leaf-first chain.
    let resolve = |chain: &[Vec<u8>]| {
        assert_eq!(chain, &[vec![1_u8]]);
        Some(public_jwk(algorithm, name, &issuer_public))
    };
    verify_sd_jwt_receipt_with_x5c_jwk(&compact, &receipt_policy, resolve)
        .expect("authenticated x5c receipt");
    let policy = SdJwtCredentialVerificationPolicy::new(ISSUER, VCT, &holder, &holder_public, NOW);
    verify_sd_jwt_credential_with_x5c_jwk(&compact, &policy, resolve)
        .expect("authenticated stored x5c credential");
    let error = verify_sd_jwt_receipt_with_x5c_jwk(&compact, &receipt_policy, |_| {
        Some(public_jwk(algorithm, name, &holder_public))
    })
    .expect_err("a different key cannot authenticate this issuer");
    assert_eq!(
        IdentityCoreErrorReason::from(error),
        IdentityCoreErrorReason::from(SdJwtEnvelopeError::InvalidIssuerJwt)
    );
}

fn public_jwk(algorithm: Algorithm, name: &str, public: &[u8]) -> Jwk {
    let options = JwkOptions {
        alg: true,
        use_sig: true,
        use_enc: false,
        kid: None,
    };
    match algorithm {
        Algorithm::Ed25519 => Jwk::Okp(
            ed25519_public_key_to_jwk(public, options)
                .expect("Ed25519")
                .into(),
        ),
        Algorithm::P256 => Jwk::Ec(p256_public_key_to_jwk(public, options).expect("P-256")),
        Algorithm::Secp256k1 => {
            Jwk::Ec(secp256k1_public_key_to_jwk(public, options).expect("secp256k1"))
        }
        _ => Jwk::Akp(AkpJwk {
            kty: "AKP".to_owned(),
            alg: name.to_owned(),
            public_key: bytes_to_base64url(public),
            use_: None,
            kid: None,
        }),
    }
}

fn bind_certificate_header(
    issuer_jwt: &str,
    disclosures: &[String],
    algorithm: Algorithm,
    name: &str,
    private_key: &[u8],
) -> String {
    let (_, remainder) = issuer_jwt.split_once('.').expect("protected header");
    let (payload, _) = remainder.split_once('.').expect("signed claims");
    let header = json!({"alg": name, "typ": "dc+sd-jwt", "x5c": ["AQ=="]});
    let protected = bytes_to_base64url(header.to_string().as_bytes());
    let signing_input = format!("{protected}.{payload}");
    let signature =
        sign(algorithm, private_key, signing_input.as_bytes()).expect("issuer signature");
    let signature = if algorithm == Algorithm::P256 {
        reallyme_crypto::p256::p256_ecdsa_der_to_jose_signature(&signature)
            .expect("ES256 JOSE signature")
            .to_vec()
    } else {
        signature
    };
    let issuer_jwt = format!("{signing_input}.{}", bytes_to_base64url(&signature));
    reallyme_sd_jwt::serialize_sd_jwt_compact(&issuer_jwt, disclosures).expect("SD-JWT framing")
}
