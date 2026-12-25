// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(missing_docs, clippy::expect_used, clippy::indexing_slicing)]

use codec_base64url::base64url_to_bytes;
use crypto_core::Algorithm;
use crypto_dispatch::generate_keypair;
use envelopes_jwk::{ed25519_public_key_to_jwk, Jwk, JwkOptions};
use reallyme_ssi_proto::generated::json::JsonValue;
use serde_json::{json, Value};

fn issuer() -> (Jwk, zeroize::Zeroizing<Vec<u8>>) {
    let (public, private) = generate_keypair(Algorithm::Ed25519).expect("test key");
    let jwk = ed25519_public_key_to_jwk(
        &public,
        JwkOptions {
            alg: true,
            use_sig: true,
            use_enc: false,
            kid: None,
        },
    )
    .expect("public JWK");
    (Jwk::Okp(jwk.into()), private)
}

fn claims() -> Value {
    json!({
        "alpha": 1, "beta": 2, "gamma": 3,
        "person": {"given_name": "Ada", "family_name": "Example", "country": "GB"},
        "address": {"street": "Example", "city": "Example", "country": "GB"},
        "roles": [{"alpha": 1, "beta": 2, "gamma": 3}]
    })
}

fn assert_sorted(value: &Value) -> usize {
    match value {
        Value::Object(members) => {
            let here = members.get("_sd").map_or(0, |digests| {
                let digests = digests.as_array().expect("digest array");
                assert!(digests.iter().all(Value::is_string));
                assert!(
                    digests
                        .windows(2)
                        .all(|pair| pair[0].as_str() < pair[1].as_str()),
                    "real disclosure digests must be sorted even without decoys"
                );
                usize::from(digests.len() >= 3)
            });
            here.checked_add(members.values().map(assert_sorted).sum::<usize>())
                .expect("bounded fixture count")
        }
        Value::Array(items) => items.iter().map(assert_sorted).sum(),
        _ => 0,
    }
}

fn payload(jwt: &str) -> Value {
    let encoded = jwt.split('.').nth(1).expect("payload segment");
    serde_json::from_slice(&base64url_to_bytes(encoded).expect("payload base64"))
        .expect("payload JSON")
}

fn disclosure_value(encoded: &str) -> Value {
    serde_json::from_slice(&base64url_to_bytes(encoded).expect("disclosure base64"))
        .expect("disclosure JSON")
}

use identity_vc_ietf_sd_jwt::{
    issue_ietf_sd_jwt_vc, issue_rfc9901_sd_jwt, DecoyPolicy, IetfSdJwtIssueInput,
    Rfc9901IssueInput, SelectiveDisclosureStrategy,
};

#[test]
fn rfc9901_zero_decoys_sort_root_nested_and_array_object_digests() {
    let (jwk, private) = issuer();
    let mut input = Rfc9901IssueInput::new(
        "https://issuer.example",
        serde_json::from_value::<JsonValue>(claims()).expect("valid JSON fixture"),
    );
    input.strategy = SelectiveDisclosureStrategy::AllLevels;
    input.decoys = DecoyPolicy::none();
    let issued = issue_rfc9901_sd_jwt(&input, &jwk, &private).expect("issue");
    let count = assert_sorted(&payload(&issued.issuer_signed_jwt))
        + issued
            .disclosures
            .iter()
            .map(|encoded| assert_sorted(&disclosure_value(encoded)))
            .sum::<usize>();
    assert_eq!(
        count, 4,
        "root, two nested objects and an object inside an array"
    );
}

#[test]
fn legacy_issuance_sorts_real_disclosure_digests_without_decoys() {
    let (jwk, private) = issuer();
    let mut input = IetfSdJwtIssueInput::new("https://issuer.example");
    input.selective_claims = claim_fixture::claims_from_map(claims().as_object().expect("claims"));
    let issued = issue_ietf_sd_jwt_vc(&input, &jwk, &private).expect("issue");
    let value = payload(&issued.issuer_signed_jwt);
    assert_eq!(assert_sorted(&value), 1);
    assert_eq!(
        value["_sd"].as_array().expect("digests").len(),
        issued.disclosures.len()
    );
}

#[path = "support/claims.rs"]
mod claim_fixture;
