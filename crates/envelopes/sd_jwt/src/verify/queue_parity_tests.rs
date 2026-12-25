// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(any(feature = "native", all(target_arch = "wasm32", feature = "wasm")))]
#![allow(clippy::expect_used)]

#[cfg(not(target_arch = "wasm32"))]
#[path = "queue_benchmark_tests.rs"]
mod queue_benchmark_tests;
#[path = "queue_tail_benchmark_tests.rs"]
mod queue_tail_benchmark_tests;

use reallyme_crypto::core::Algorithm;
use reallyme_crypto::dispatch::generate_keypair;
use reallyme_crypto::jwk::{ed25519_public_key_to_jwk, Jwk, JwkOptions};
use reallyme_jose::jwt::{encode_signed_jwt_with_header_options, JwtHeaderEncodeOptions};
use reallyme_ssi_proto::generated::json::JsonValue;
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use super::{verify_sd_jwt, verify_sd_jwt_with, SdJwtVerificationOptions};
use crate::present::schedule_authenticated_disclosures_tests::resolve_sd_jwt_payload_queued;
use crate::{
    create_array_element_disclosure, create_object_property_disclosure, digest_disclosure,
    serialize_sd_jwt_compact, Disclosure, SdJwtEnvelopeError, SdJwtHashAlgorithm,
    MAX_SD_JWT_DISCLOSURES,
};

const ISSUER_TYPE: &str = "urn:example:queue-parity";
const VERIFY_TIME: u64 = 1_738_100_100;
const FIXTURE_SALT: &str = "MDEyMzQ1Njc4OWFiY2RlZg";

struct Issuer {
    jwk: Jwk,
    public: Vec<u8>,
    private: Zeroizing<Vec<u8>>,
}

impl Issuer {
    fn new() -> Self {
        let (public, private) = generate_keypair(Algorithm::Ed25519).expect("issuer key pair");
        let jwk = ed25519_public_key_to_jwk(
            &public,
            JwkOptions {
                alg: true,
                use_sig: true,
                use_enc: false,
                kid: None,
            },
        )
        .expect("issuer JWK");
        Self {
            jwk: Jwk::Okp(jwk.into()),
            public,
            private,
        }
    }

    fn sign(&self, payload: &Value) -> String {
        encode_signed_jwt_with_header_options(
            payload,
            &self.jwk,
            &self.private,
            &JwtHeaderEncodeOptions::new(Some("dc+sd-jwt".to_owned())),
        )
        .expect("sign fixture")
    }

    fn compare(
        &self,
        jwt: &str,
        disclosures: impl IntoIterator<Item = impl AsRef<str>>,
        options: &SdJwtVerificationOptions<'_>,
        expected: Result<Value, SdJwtEnvelopeError>,
    ) {
        let encoded = disclosures
            .into_iter()
            .map(|value| value.as_ref().to_owned())
            .collect::<Vec<_>>();
        let compact = serialize_sd_jwt_compact(jwt, &encoded).expect("serialize fixture");
        let retry = verify_sd_jwt(&compact, &self.jwk, &self.public, options);
        let queued = verify_sd_jwt_with(
            &compact,
            &self.jwk,
            &self.public,
            options,
            resolve_sd_jwt_payload_queued,
        );
        assert_eq!(queued, retry);
        assert_eq!(
            retry.map(|verified| serde_json::to_value(verified.resolved_payload())
                .expect("serializable JSON fixture")),
            expected
        );
    }
}

fn object(name: &str, claim: Value) -> Disclosure {
    create_object_property_disclosure(
        FIXTURE_SALT,
        name,
        serde_json::from_value::<JsonValue>(claim.clone()).expect("valid JSON fixture"),
    )
    .expect("object disclosure")
}

fn array_element(claim: Value) -> Disclosure {
    create_array_element_disclosure(
        FIXTURE_SALT,
        serde_json::from_value::<JsonValue>(claim.clone()).expect("valid JSON fixture"),
    )
    .expect("array disclosure")
}

fn digest(disclosure: &Disclosure) -> String {
    digest_disclosure(disclosure.encoded(), SdJwtHashAlgorithm::Sha256).expect("disclosure digest")
}

#[test]
fn queue_matches_retries_for_nested_claims_in_both_orders() {
    let issuer = Issuer::new();
    let city = object("city", json!("Valletta"));
    let slot = array_element(json!({"_sd": [digest(&city)]}));
    let parent = object(
        "address",
        json!({"locations": ["before", {"...": digest(&slot)}, "after"]}),
    );
    let jwt = issuer.sign(&json!({"vct": ISSUER_TYPE, "_sd": [digest(&parent)]}));
    let options = SdJwtVerificationOptions::new(VERIFY_TIME);
    for disclosures in [
        [&parent, &slot, &city],
        [&city, &slot, &parent],
        [&slot, &parent, &city],
    ] {
        issuer.compare(
            &jwt,
            disclosures.into_iter().map(Disclosure::encoded),
            &options,
            Ok(json!({"vct": ISSUER_TYPE, "address": {"locations": ["before", {"city": "Valletta"}, "after"]}})),
        );
    }
    issuer.compare(
        &jwt,
        [parent.encoded()],
        &options,
        Ok(json!({"vct": ISSUER_TYPE, "address": {"locations": ["before", "after"]}})),
    );
    issuer.compare(
        &jwt,
        [city.encoded(), parent.encoded()],
        &options,
        Err(SdJwtEnvelopeError::UnmatchedDisclosure),
    );
    issuer.compare(
        &jwt,
        [parent.encoded(), parent.encoded()],
        &options,
        Err(SdJwtEnvelopeError::DuplicateDisclosure),
    );

    let collision =
        issuer.sign(&json!({"vct": ISSUER_TYPE, "address": {}, "_sd": [digest(&parent)]}));
    issuer.compare(
        &collision,
        [parent.encoded()],
        &options,
        Err(SdJwtEnvelopeError::ConflictingDisclosureClaim),
    );
}

#[test]
fn queue_preserves_first_typed_error_when_a_child_competes_with_a_sibling() {
    let issuer = Issuer::new();
    let malformed = object("malformed", json!({"_sd_alg": "sha-256"}));
    let left = object("left", json!({"_sd": [digest(&malformed)]}));
    // This subtree re-registers an issuer commitment and would fail if
    // attempted before the malformed child.
    let right = object("right", json!({"_sd": [digest(&left)]}));
    let jwt = issuer.sign(&json!({"vct": ISSUER_TYPE, "_sd": [digest(&left), digest(&right)]}));
    let options = SdJwtVerificationOptions::new(VERIFY_TIME);
    issuer.compare(
        &jwt,
        [left.encoded(), malformed.encoded(), right.encoded()],
        &options,
        Err(SdJwtEnvelopeError::InvalidReservedClaimPlacement),
    );
    issuer.compare(
        &jwt,
        [malformed.encoded(), left.encoded(), right.encoded()],
        &options,
        Err(SdJwtEnvelopeError::DuplicateDigest),
    );

    // Unpresented commitments still participate in global uniqueness.
    let hidden = array_element(json!("hidden"));
    let hidden_digest = digest(&hidden);
    let left = object("left", json!({"_sd": [hidden_digest]}));
    let right = object("right", json!([{"...": hidden_digest}]));
    let jwt = issuer.sign(&json!({"vct": ISSUER_TYPE, "_sd": [digest(&left), digest(&right)]}));
    issuer.compare(
        &jwt,
        [left.encoded(), right.encoded()],
        &options,
        Err(SdJwtEnvelopeError::DuplicateDigest),
    );
}

#[test]
fn queue_matches_retries_for_signed_graph_at_the_disclosure_cap() {
    const BRANCHES: usize = 8;
    const CHILDREN: usize = 31;
    let issuer = Issuer::new();
    let mut parents = Vec::new();
    assert!(parents.try_reserve_exact(BRANCHES).is_ok());
    let mut children = Vec::with_capacity(MAX_SD_JWT_DISCLOSURES);
    let mut expected = Map::from_iter([("vct".to_owned(), json!(ISSUER_TYPE))]);
    for branch in 0..BRANCHES {
        let mut commitments = Vec::new();
        assert!(commitments.try_reserve_exact(CHILDREN).is_ok());
        let mut claims = Vec::new();
        assert!(claims.try_reserve_exact(CHILDREN).is_ok());
        for slot in 0..CHILDREN {
            let claim = json!({"branch": branch, "slot": slot});
            let disclosure = array_element(claim.clone());
            commitments.push(json!({"...": digest(&disclosure)}));
            children.push(disclosure);
            claims.push(claim);
        }
        let name = format!("branch_{branch}");
        parents.push(object(&name, Value::Array(commitments)));
        expected.insert(name, Value::Array(claims));
    }
    let jwt = issuer.sign(&json!({
        "vct": ISSUER_TYPE,
        "_sd": parents.iter().map(digest).collect::<Vec<_>>(),
    }));
    let options = SdJwtVerificationOptions::new(VERIFY_TIME);
    let entries = children.iter().chain(&parents).map(Disclosure::encoded);
    assert_eq!(entries.clone().count(), MAX_SD_JWT_DISCLOSURES);
    for reversed in [false, true] {
        let mut disclosures = entries.clone().collect::<Vec<_>>();
        if reversed {
            disclosures.reverse();
        }
        issuer.compare(
            &jwt,
            disclosures,
            &options,
            Ok(Value::Object(expected.clone())),
        );
    }
    let parent_gap = children
        .iter()
        .chain(parents.iter().skip(1))
        .map(Disclosure::encoded);
    issuer.compare(
        &jwt,
        parent_gap,
        &options,
        Err(SdJwtEnvelopeError::UnmatchedDisclosure),
    );

    let mut constrained = options;
    constrained.processing_policy.max_nodes = MAX_SD_JWT_DISCLOSURES;
    issuer.compare(
        &jwt,
        entries,
        &constrained,
        Err(SdJwtEnvelopeError::ProcessingNodeLimitExceeded),
    );
}
