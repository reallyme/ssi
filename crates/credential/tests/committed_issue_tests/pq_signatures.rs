// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{base_input, BTreeMap, CryptoAlgorithm, IdentityReason};
use crypto_core::contract_constants::{ml_dsa_44, ml_dsa_65, ml_dsa_87};
use crypto_dispatch::{generate_keypair, sign};
use reallyme_credential::committed::{
    canonical::canonical_credential_bytes,
    error::VcError,
    issue::{issue_credential_with_payload_signer, CredentialPayloadSigner, OsSaltRng},
    model::{CredentialAlgorithm, PublicKeyRepresentation, RawPublicKeySerialization},
    signed_envelope::{decode_signed_envelope_cbor, encode_signed_envelope_cbor},
    verify::verify_credential,
};
use reallyme_credential::{
    verify_credential_issuer_signature, CredentialSignatureReason, DispatchCredentialIssuerVerifier,
};

struct ExternalSigner<'a> {
    algorithm: CryptoAlgorithm,
    secret: &'a [u8],
}

impl CredentialPayloadSigner for ExternalSigner<'_> {
    fn algorithm(&self) -> CryptoAlgorithm {
        self.algorithm
    }

    fn sign_payload(&self, payload: &[u8]) -> Result<Vec<u8>, VcError> {
        sign(self.algorithm, self.secret, payload).map_err(|_| VcError::InvalidCredential)
    }
}

const SUITES: [(CredentialAlgorithm, CryptoAlgorithm); 9] = [
    (CredentialAlgorithm::MlDsa44, CryptoAlgorithm::MlDsa44),
    (CredentialAlgorithm::MlDsa65, CryptoAlgorithm::MlDsa65),
    (CredentialAlgorithm::MlDsa87, CryptoAlgorithm::MlDsa87),
    (
        CredentialAlgorithm::SlhDsaSha2128s,
        CryptoAlgorithm::SlhDsaSha2_128s,
    ),
    (
        CredentialAlgorithm::SlhDsaSha2128f,
        CryptoAlgorithm::SlhDsaSha2_128f,
    ),
    (
        CredentialAlgorithm::SlhDsaSha2192s,
        CryptoAlgorithm::SlhDsaSha2_192s,
    ),
    (
        CredentialAlgorithm::SlhDsaSha2192f,
        CryptoAlgorithm::SlhDsaSha2_192f,
    ),
    (
        CredentialAlgorithm::SlhDsaSha2256s,
        CryptoAlgorithm::SlhDsaSha2_256s,
    ),
    (
        CredentialAlgorithm::SlhDsaSha2256f,
        CryptoAlgorithm::SlhDsaSha2_256f,
    ),
];

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn committed_post_quantum_issuance_verifies_each_parameter_set() {
    let mut claims = BTreeMap::new();
    claims.insert(
        "age".into(),
        serde_json::from_value::<reallyme_ssi_proto::generated::json::JsonValue>(
            serde_json::json!(42),
        )
        .unwrap(),
    );

    for (key_algorithm, algorithm) in SUITES {
        let (public, private) = generate_keypair(algorithm).unwrap();
        let mut input = base_input();
        input.issuer_verification_key.alg = key_algorithm;
        input.issuer_verification_key.public_key = PublicKeyRepresentation::Raw {
            serialization: RawPublicKeySerialization::FixedWidth,
            bytes: public.clone(),
        };
        let expected_key = input.issuer_verification_key.clone();
        if algorithm.slh_dsa_sizes().is_some() {
            let mut jwk_key = expected_key.clone();
            let jwk = |key_algorithm: CryptoAlgorithm| {
                let value = serde_json::json!({
                    "kty": "AKP",
                    "alg": key_algorithm.as_str(),
                    "pub": reallyme_codec::base64url::bytes_to_base64url(&public),
                    "key_ops": ["verify"],
                });
                PublicKeyRepresentation::JwkJson(serde_json::to_vec(&value).unwrap())
            };
            jwk_key.public_key = jwk(algorithm);
            assert_eq!(
                reallyme_credential_claims::public_key_bytes(&jwk_key).unwrap(),
                public
            );
            let different_suite = if algorithm == CryptoAlgorithm::SlhDsaSha2_128s {
                CryptoAlgorithm::SlhDsaSha2_128f
            } else {
                CryptoAlgorithm::SlhDsaSha2_128s
            };
            jwk_key.public_key = jwk(different_suite);
            assert!(reallyme_credential_claims::public_key_bytes(&jwk_key).is_err());
        }
        let mut issued = issue_credential_with_payload_signer(
            input,
            &claims,
            &ExternalSigner {
                algorithm,
                secret: &private,
            },
            &mut OsSaltRng,
        )
        .unwrap();

        let signature_width = match algorithm {
            CryptoAlgorithm::MlDsa44 => ml_dsa_44::ML_DSA_44_SIGNATURE_LEN,
            CryptoAlgorithm::MlDsa65 => ml_dsa_65::ML_DSA_65_SIGNATURE_LEN,
            CryptoAlgorithm::MlDsa87 => ml_dsa_87::ML_DSA_87_SIGNATURE_LEN,
            _ => algorithm.slh_dsa_sizes().unwrap().signature,
        };
        assert_eq!(
            issued.envelope.issuer_signature.raw_rs.len(),
            signature_width
        );
        assert!(issued.proof_binding.is_none());
        let verifier = DispatchCredentialIssuerVerifier {
            public_key: &public,
            expected_verification_key: &expected_key,
        };
        verify_credential_issuer_signature(&issued.envelope, &verifier).unwrap();
        verify_credential(
            &issued.envelope,
            algorithm,
            &public,
            Some(&issued.subject_bundle),
        )
        .unwrap();
        let serialized = encode_signed_envelope_cbor(&issued.envelope).unwrap();
        let (payload, signature) = decode_signed_envelope_cbor(&serialized).unwrap();
        assert_eq!(
            payload,
            canonical_credential_bytes(&issued.envelope).unwrap()
        );
        assert!(signature == issued.envelope.issuer_signature);

        issued.envelope.issuer_country = "FR".into();
        assert_eq!(
            IdentityReason::from(
                verify_credential_issuer_signature(&issued.envelope, &verifier).unwrap_err()
            ),
            IdentityReason::from(CredentialSignatureReason::VerificationFailed)
        );
        issued.envelope.issuer_country = "EU".into();
        issued.envelope.issuer_signature.raw_rs.pop().unwrap();
        assert!(encode_signed_envelope_cbor(&issued.envelope).is_err());
        assert_eq!(
            IdentityReason::from(
                verify_credential(&issued.envelope, algorithm, &public, None).unwrap_err()
            ),
            IdentityReason::from(VcError::InvalidCredential)
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn committed_post_quantum_issuance_rejects_a_foreign_signing_key() {
    let mut claims = BTreeMap::new();
    claims.insert(
        "age".into(),
        serde_json::from_value::<reallyme_ssi_proto::generated::json::JsonValue>(
            serde_json::json!(42),
        )
        .unwrap(),
    );

    for (key_algorithm, algorithm) in [
        (CredentialAlgorithm::MlDsa44, CryptoAlgorithm::MlDsa44),
        (
            CredentialAlgorithm::SlhDsaSha2128f,
            CryptoAlgorithm::SlhDsaSha2_128f,
        ),
    ] {
        let (public, _) = generate_keypair(algorithm).unwrap();
        let (_, foreign_secret) = generate_keypair(algorithm).unwrap();
        let mut input = base_input();
        input.issuer_verification_key.alg = key_algorithm;
        input.issuer_verification_key.public_key = PublicKeyRepresentation::Raw {
            serialization: RawPublicKeySerialization::FixedWidth,
            bytes: public,
        };

        let error = issue_credential_with_payload_signer(
            input,
            &claims,
            &ExternalSigner {
                algorithm,
                secret: &foreign_secret,
            },
            &mut OsSaltRng,
        )
        .unwrap_err();
        assert_eq!(
            IdentityReason::from(error),
            IdentityReason::from(VcError::InvalidCredential)
        );
    }
}
