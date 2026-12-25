// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "native")]
#![allow(clippy::unwrap_used)]

use buffa::Message;
use reallyme_codec::base64url::bytes_to_base64url;
use reallyme_crypto::ed25519::{generate_ed25519_keypair_from_seed, sign_ed25519};
use reallyme_crypto::p256::{
    decompress_public_key, generate_p256_keypair_from_secret_key, P256_ECDSA_JOSE_SIGNATURE_LEN,
};
use reallyme_jose::api::contract::JoseExternalJwsAlgorithm;
use reallyme_jose::jws::suites::es256::sign_p256_jose_prehash;
use reallyme_ssi_proto::generated::proto::identity::trust::federation::v1::{
    EntityConfigurationHeader, FederationSigningJwk, FederationSigningJwkSet,
    FederationTrustChainCandidate, ValidateFederationTrustChain, ValidatedFederationTrustChain,
};
use reallyme_ssi_proto::generated::proto::reallyme::{
    identity::common::v1::IdentityStackError, identity_core::v1::IdentityCoreErrorReason,
};
use reallyme_ssi_proto::upstream_failure::{JoseErrorReason, UpstreamFailure};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::jwt::{sign_compact_jwt, JwtSigner};
use crate::{OauthError, OauthResult, Reason};

use super::super::statement_keys::verify_signature;
use super::{validate_trust_chain, ENTITY_STATEMENT_TYPE};

const LEAF: &str = "https://wallet.member.example.org";
const INTERMEDIATE: &str = "https://authority.example.org";
const ANCHOR: &str = "https://anchor.example.org";
const NOW: f64 = 1_800_000_100.0;
const EXPIRY: f64 = 1_800_000_150.25;

#[test]
fn federation_es256_preserves_malformed_and_mismatched_signature_reasons() {
    let (public, secret) = generate_p256_keypair_from_secret_key(&Zeroizing::new([9; 32])).unwrap();
    let public = decompress_public_key(&public).unwrap();
    let x = public.get(1..33).unwrap();
    let y = public.get(33..65).unwrap();
    let keys = FederationSigningJwkSet::default().with_keys(vec![FederationSigningJwk::default()
        .with_kid("federation-es256")
        .with_kty("EC")
        .with_crv("P-256")
        .with_x(bytes_to_base64url(x))
        .with_y(bytes_to_base64url(y))]);
    let header = EntityConfigurationHeader::default()
        .with_alg("ES256")
        .with_kid("federation-es256");
    let input = b"federation statement";
    let signature = sign_p256_jose_prehash(&secret, input).unwrap();
    let verify = |input: &[u8], signature: &[u8]| {
        verify_signature(
            JoseExternalJwsAlgorithm::JOSE_EXTERNAL_JWS_ALGORITHM_ES256,
            &header,
            &keys,
            None,
            input,
            signature,
        )
    };
    assert_eq!(verify(input, &signature), Ok(()));

    for (failure, upstream) in [
        (
            verify(input, signature.get(..63).unwrap()).unwrap_err(),
            JoseErrorReason::JOSE_ERROR_REASON_JWS_INVALID_SIGNATURE,
        ),
        (
            verify(input, &[0; P256_ECDSA_JOSE_SIGNATURE_LEN]).unwrap_err(),
            JoseErrorReason::JOSE_ERROR_REASON_JWS_BAD_RAW_SIGNATURE,
        ),
        (
            verify(b"changed statement", &signature).unwrap_err(),
            JoseErrorReason::JOSE_ERROR_REASON_JWS_INVALID_SIGNATURE,
        ),
    ] {
        let context = IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_INVALID_SIGNATURE;
        assert_eq!(failure.reason(), Reason::VerificationFailed);
        assert_eq!(IdentityCoreErrorReason::from(failure), context);
        assert_eq!(
            IdentityStackError::from(failure),
            IdentityStackError::from(UpstreamFailure::jose(upstream, context)),
        );
    }
}

pub(in crate::federation) struct TestKey {
    kid: &'static str,
    public: Vec<u8>,
    secret: Zeroizing<Vec<u8>>,
}

impl TestKey {
    pub(in crate::federation) fn new(label: &'static str, material: u8) -> Self {
        let (public, secret) = generate_ed25519_keypair_from_seed(&[material; 32]).unwrap();
        Self {
            kid: label,
            public,
            secret,
        }
    }

    pub(in crate::federation) fn jwks(&self) -> Value {
        json!({ "keys": [{
            "kty": "OKP",
            "kid": self.kid,
            "crv": "Ed25519",
            "x": bytes_to_base64url(&self.public),
            "use": "sig",
        }] })
    }
}

impl JwtSigner for TestKey {
    fn algorithm(&self) -> &'static str {
        "EdDSA"
    }

    fn sign(&self, input: &[u8]) -> OauthResult<Vec<u8>> {
        sign_ed25519(&self.secret, input).map_err(|_| OauthError::new(Reason::SigningFailed))
    }
}

pub(in crate::federation) fn statement(
    signer: &TestKey,
    mut claims: Value,
) -> reallyme_ssi_proto::GuardedBytes {
    let fields = claims.as_object_mut().unwrap();
    fields.entry("iat").or_insert_with(|| json!(1_800_000_000));
    fields.entry("exp").or_insert_with(|| json!(1_800_000_200));
    let header = EntityConfigurationHeader::default()
        .with_typ(ENTITY_STATEMENT_TYPE.to_owned())
        .with_alg(signer.algorithm().to_owned())
        .with_kid(signer.kid.to_owned());
    sign_compact_jwt(
        &header,
        &serde_json::from_value::<reallyme_ssi_proto::generated::json::JsonValue>(claims.clone())
            .unwrap(),
        signer,
    )
    .unwrap()
    .as_str()
    .as_bytes()
    .to_vec()
    .into()
}

struct ChainFixture {
    leaf: TestKey,
    intermediate: TestKey,
    anchor: TestKey,
}

impl ChainFixture {
    fn new() -> Self {
        Self {
            leaf: TestKey::new("leaf", 1),
            intermediate: TestKey::new("intermediate", 2),
            anchor: TestKey::new("anchor", 3),
        }
    }

    fn request(&self, anchor_constraints: Value, leaf_keys: Value) -> ValidateFederationTrustChain {
        let leaf = statement(
            &self.leaf,
            json!({
                "iss": LEAF, "sub": LEAF, "jwks": self.leaf.jwks(),
                "authority_hints": [INTERMEDIATE],
                "metadata": {
                    "federation_entity": { "organization_name": "Wallet Operator" },
                    "openid_relying_party": { "client_name": "Before override" },
                    "openid_provider": { "issuer": LEAF }
                }
            }),
        );
        let near_edge = statement(
            &self.intermediate,
            json!({
                "iss": INTERMEDIATE, "sub": LEAF, "jwks": leaf_keys,
                "metadata": { "openid_relying_party": { "client_name": "Superior name" } }
            }),
        );
        let far_edge = statement(
            &self.anchor,
            json!({
                "iss": ANCHOR, "sub": INTERMEDIATE, "exp": EXPIRY,
                "jwks": self.intermediate.jwks(), "constraints": anchor_constraints,
                "metadata_policy": { "openid_relying_party": {
                    "application_type": { "value": "native" }
                }}
            }),
        );
        let root = statement(
            &self.anchor,
            json!({
                "iss": ANCHOR, "sub": ANCHOR, "jwks": self.anchor.jwks(),
            }),
        );
        ValidateFederationTrustChain::default()
            .with_subject_entity_id(LEAF.to_owned())
            .with_trust_anchor_entity_id(ANCHOR.to_owned())
            .with_evaluated_at(NOW)
            .with_trust_anchor_jwks_json(serde_json::to_vec(&self.anchor.jwks()).unwrap())
            .with_candidate(
                FederationTrustChainCandidate::default()
                    .with_trust_anchor_entity_id(ANCHOR.to_owned())
                    .with_statements(vec![leaf, near_edge, far_edge, root]),
            )
    }
}

#[test]
fn authenticates_signed_multi_edge_chain_and_resolves_overrides_constraints_and_policy() {
    let fixture = ChainFixture::new();
    let request = fixture.request(json!({
        "max_path_length": 1,
        "naming_constraints": { "permitted": [".example.org"], "excluded": ["blocked.example.org"] },
        "allowed_entity_types": ["openid_relying_party"],
    }), fixture.leaf.jwks());
    let encoded = Zeroizing::new(request.encode_to_vec());
    let decoded = ValidateFederationTrustChain::decode(&mut encoded.as_slice()).unwrap();
    let report = validate_trust_chain(&decoded).unwrap();
    assert_eq!(report.subject_entity_id.as_ref(), LEAF);
    assert_eq!(report.trust_anchor_entity_id.as_ref(), ANCHOR);
    assert_eq!(report.valid_until.to_bits(), EXPIRY.to_bits());
    let metadata: Value = serde_json::from_slice(&report.resolved_metadata_json).unwrap();
    assert_eq!(
        metadata,
        json!({
            "federation_entity": { "organization_name": "Wallet Operator" },
            "openid_relying_party": { "client_name": "Superior name", "application_type": "native" },
        })
    );
    let receipt = Zeroizing::new(report.encode_to_vec());
    assert_eq!(
        ValidatedFederationTrustChain::decode(&mut receipt.as_slice()).unwrap(),
        report
    );
}

#[test]
fn rejects_wrong_anchor_endorsements_expired_statements_and_broken_order() {
    let fixture = ChainFixture::new();
    let unrelated_anchor = TestKey::new("anchor", 5);
    let wrong_pin = fixture
        .request(json!({}), fixture.leaf.jwks())
        .with_trust_anchor_jwks_json(serde_json::to_vec(&unrelated_anchor.jwks()).unwrap());
    assert_eq!(
        validate_trust_chain(&wrong_pin).unwrap_err().reason(),
        Reason::VerificationFailed
    );

    let unrelated_leaf = TestKey::new("leaf", 6);
    let wrong_endorsement = fixture.request(json!({}), unrelated_leaf.jwks());
    assert_eq!(
        validate_trust_chain(&wrong_endorsement)
            .unwrap_err()
            .reason(),
        Reason::VerificationFailed
    );

    let expired = fixture
        .request(json!({}), fixture.leaf.jwks())
        .with_evaluated_at(EXPIRY);
    assert_eq!(
        validate_trust_chain(&expired).unwrap_err().reason(),
        Reason::VerificationFailed
    );

    let mut broken = fixture.request(json!({}), fixture.leaf.jwks());
    let candidate = broken.candidate.as_option_mut().unwrap();
    let mut unordered = candidate.statements.iter().cloned().collect::<Vec<_>>();
    unordered.swap(1, 2);
    candidate.statements = unordered.into();
    assert_eq!(
        validate_trust_chain(&broken).unwrap_err().reason(),
        Reason::InvalidMetadata
    );
}

#[test]
fn rejects_incompatible_path_length_or_name_constraints() {
    let fixture = ChainFixture::new();
    for constraints in [
        json!({"max_path_length": 0}),
        json!({"naming_constraints": {"excluded": [".member.example.org"]}}),
        json!({"naming_constraints": {"permitted": [".not-example.org"]}}),
    ] {
        let request = fixture.request(constraints, fixture.leaf.jwks());
        assert_eq!(
            validate_trust_chain(&request).unwrap_err().reason(),
            Reason::VerificationFailed
        );
    }
    let malformed = fixture.request(json!({"max_path_length": "1"}), fixture.leaf.jwks());
    assert_eq!(
        validate_trust_chain(&malformed).unwrap_err().reason(),
        Reason::InvalidMetadata
    );
}

#[test]
fn authenticates_rsa_anchor_configuration_against_independent_openssl_signature() {
    let jwks = include_bytes!("../../tests/federation_fixtures/anchor-rs256.jwks");
    let token = include_bytes!("../../tests/federation_fixtures/anchor-rs256.jwt");
    let request = ValidateFederationTrustChain::default()
        .with_subject_entity_id(ANCHOR.to_owned())
        .with_trust_anchor_entity_id(ANCHOR.to_owned())
        .with_evaluated_at(NOW)
        .with_trust_anchor_jwks_json(jwks.to_vec())
        .with_candidate(
            FederationTrustChainCandidate::default()
                .with_trust_anchor_entity_id(ANCHOR.to_owned())
                .with_statements(vec![token.to_vec().into()]),
        );
    let verified = validate_trust_chain(&request).unwrap();
    assert_eq!(verified.resolved_metadata_json.as_slice(), b"{}");
}
