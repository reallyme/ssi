// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Differential coverage of signed SD-JWT reconstruction and processing limits.

#![cfg(all(feature = "native", not(target_arch = "wasm32")))]
#![allow(clippy::expect_used)]

use crypto_core::Algorithm;
use crypto_dispatch::generate_keypair;
use envelopes_jwk::{Jwk, OkpJwk};
use envelopes_jwt::jwt::{encode_signed_jwt_with_header_options, JwtHeaderEncodeOptions};
use identity_vc_ietf_sd_jwt::{
    verify_rfc9901_sd_jwt, IetfSdJwtTemporalPolicy, IetfSdJwtVcError, SdJwtArtifact,
};
use reallyme_sd_jwt::{
    create_array_element_disclosure, create_object_property_disclosure, digest_disclosure,
    verify_sd_jwt, Disclosure, SdJwtEnvelopeError, SdJwtHashAlgorithm, SdJwtProcessingPolicy,
    SdJwtVerificationOptions, MAX_SD_JWT_DISCLOSURES, MAX_SD_JWT_PROCESSING_DEPTH,
    MAX_SD_JWT_PROCESSING_NODES,
};
use reallyme_ssi_proto::generated::json::JsonValue;
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

#[path = "signed_reconstruction_parity/dependency_tests.rs"]
mod dependency_tests;

const ISSUER: &str = "https://issuer.example";
const VCT: &str = "urn:example:reconstruction";
const VERIFY_NOW_UNIX: u64 = 1_738_100_100;
const SALT: &str = "MDEyMzQ1Njc4OWFiY2RlZg";
const CREDENTIAL_MAX_DEPTH: usize = 32;
const ENVELOPE_DEFAULT_DEPTH: usize = 64;
const DEFAULT_MAX_NODES: usize = 16_384;
const PAYLOAD_BASE_NODES: usize = 3; // Root, issuer, and credential type.
const LEAVES_PER_ARRAY: usize = 512;

struct Issuer {
    jwk: Jwk,
    public: Vec<u8>,
    private: Zeroizing<Vec<u8>>,
}

impl Issuer {
    fn new() -> Self {
        let (public, private) = generate_keypair(Algorithm::Ed25519).expect("generate issuer key");
        let jwk = Jwk::Okp(OkpJwk {
            kty: "OKP".to_owned(),
            crv: "Ed25519".to_owned(),
            x: codec_base64url::bytes_to_base64url(&public),
            alg: Some("EdDSA".to_owned()),
            kid: None,
            use_: None,
        });
        Self {
            jwk,
            public,
            private,
        }
    }

    fn sign(&self, claims: Value) -> SdJwtArtifact {
        let issuer_signed_jwt = encode_signed_jwt_with_header_options(
            &claims,
            &self.jwk,
            &self.private,
            &JwtHeaderEncodeOptions::new(Some("dc+sd-jwt".to_owned())),
        )
        .expect("sign corpus payload");
        SdJwtArtifact {
            issuer_signed_jwt,
            disclosures: Vec::new(),
            kb_jwt: None,
            records: Vec::new(),
        }
    }
}

fn claims(fields: Value) -> Value {
    let mut map = Map::from_iter([
        ("iss".to_owned(), json!(ISSUER)),
        ("vct".to_owned(), json!(VCT)),
    ]);
    map.extend(fields.as_object().expect("fixture fields").clone());
    Value::Object(map)
}

fn compact(artifact: &SdJwtArtifact) -> Zeroizing<String> {
    // The production serializers reject the over-limit case before either
    // verifier can inspect it. Assemble the bearer wire form from the exact
    // signed JWT and encoded disclosures passed to the credential verifier.
    let mut result = Zeroizing::new(artifact.issuer_signed_jwt.clone());
    result.push('~');
    for disclosure in &artifact.disclosures {
        result.push_str(disclosure);
        result.push('~');
    }
    result
}

fn assert_credential(
    case: &str,
    issuer: &Issuer,
    artifact: &SdJwtArtifact,
    expected: Result<&Value, IetfSdJwtVcError>,
) {
    let verified = verify_rfc9901_sd_jwt(
        artifact,
        &issuer.jwk,
        &issuer.public,
        &IetfSdJwtTemporalPolicy::new(VERIFY_NOW_UNIX),
        None,
    );
    match expected {
        Ok(expected) => assert_eq!(
            &serde_json::to_value(verified.expect(case).resolved_payload())
                .expect("serializable JSON fixture"),
            expected,
            "{case}: credential claims"
        ),
        Err(expected) => {
            let actual = verified.expect_err(case);
            assert_eq!(
                core::mem::discriminant(&actual),
                core::mem::discriminant(&expected),
                "{case}: credential error {actual:?}, expected {expected:?}"
            );
        }
    }
}

fn assert_envelope(
    case: &str,
    issuer: &Issuer,
    artifact: &SdJwtArtifact,
    policy: SdJwtProcessingPolicy,
    expected: Result<&Value, SdJwtEnvelopeError>,
) {
    let mut options = SdJwtVerificationOptions::new(VERIFY_NOW_UNIX);
    options.processing_policy = policy;
    let verified = verify_sd_jwt(&compact(artifact), &issuer.jwk, &issuer.public, &options);
    match expected {
        Ok(expected) => assert_eq!(
            &serde_json::to_value(verified.expect(case).resolved_payload())
                .expect("serializable JSON fixture"),
            expected,
            "{case}: envelope claims"
        ),
        Err(expected) => assert_eq!(
            verified.expect_err(case),
            expected,
            "{case}: envelope error"
        ),
    }
}

fn digest(disclosure: &Disclosure) -> String {
    digest_disclosure(disclosure.encoded(), SdJwtHashAlgorithm::Sha256)
        .expect("hash corpus disclosure")
}

fn below(limit: usize) -> usize {
    limit.checked_sub(1).expect("fixture limit is positive")
}

fn above(limit: usize) -> usize {
    limit.checked_add(1).expect("fixture limit fits in usize")
}

fn wrap_mixed(mut value: Value, containers: usize) -> Value {
    for index in 0..containers {
        value = if index % 2 == 0 {
            json!({"child": value})
        } else {
            json!([value])
        };
    }
    value
}

fn clear_depth(issuer: &Issuer, depth: usize) -> (SdJwtArtifact, Value) {
    let expected = claims(json!({"branch": wrap_mixed(json!("leaf"), below(depth))}));
    (issuer.sign(expected.clone()), expected)
}

fn disclosed_depth(issuer: &Issuer, depth: usize, slot_depth: usize) -> (SdJwtArtifact, Value) {
    // The authenticated pieces each fit independently. This tests the depth
    // from the issuer root after replacing the array placeholder.
    let subtree_depth = depth.checked_sub(slot_depth).expect("leaf lies in slot");
    let outer_containers = slot_depth.checked_sub(2).expect("slot lies in an array");
    let disclosed = wrap_mixed(json!("leaf"), subtree_depth);
    let disclosure = create_array_element_disclosure(
        SALT,
        serde_json::from_value::<JsonValue>(disclosed.clone()).expect("valid JSON fixture"),
    )
    .expect("encode depth disclosure");
    let before = wrap_mixed(json!([{"...": digest(&disclosure)}]), outer_containers);
    let after = wrap_mixed(json!([disclosed]), outer_containers);
    let mut artifact = issuer.sign(claims(json!({"branch": before})));
    artifact.disclosures.push(disclosure.encoded().to_owned());
    (artifact, claims(json!({"branch": after})))
}

#[test]
fn signed_depth_boundaries_match_under_the_same_policy() {
    let issuer = Issuer::new();
    let default = SdJwtProcessingPolicy::default();
    let envelope_policies = [
        (default, ENVELOPE_DEFAULT_DEPTH),
        (
            SdJwtProcessingPolicy {
                max_depth: CREDENTIAL_MAX_DEPTH,
                ..default
            },
            CREDENTIAL_MAX_DEPTH,
        ),
        (
            SdJwtProcessingPolicy {
                max_depth: usize::MAX,
                ..default
            },
            MAX_SD_JWT_PROCESSING_DEPTH,
        ),
    ];
    for limit in [
        CREDENTIAL_MAX_DEPTH,
        ENVELOPE_DEFAULT_DEPTH,
        MAX_SD_JWT_PROCESSING_DEPTH,
    ] {
        for depth in [below(limit), limit, above(limit)] {
            // Split the hard-limit fixture at depth 64 so the two signed
            // pieces stay within the underlying JSON decoder's nesting limit.
            let slot_depth = if limit == MAX_SD_JWT_PROCESSING_DEPTH {
                ENVELOPE_DEFAULT_DEPTH
            } else {
                2
            };
            let (artifact, expected) = disclosed_depth(&issuer, depth, slot_depth);
            assert_depth_outcomes(&issuer, &artifact, &expected, depth, &envelope_policies);
            if limit != MAX_SD_JWT_PROCESSING_DEPTH {
                let (artifact, expected) = clear_depth(&issuer, depth);
                assert_depth_outcomes(&issuer, &artifact, &expected, depth, &envelope_policies);
            }
        }
    }
}

fn assert_depth_outcomes(
    issuer: &Issuer,
    artifact: &SdJwtArtifact,
    expected: &Value,
    depth: usize,
    envelope_policies: &[(SdJwtProcessingPolicy, usize)],
) {
    let case = format!(
        "mixed tree at depth {depth}, {} disclosure(s)",
        artifact.disclosures.len()
    );
    assert_credential(
        &case,
        issuer,
        artifact,
        if depth <= CREDENTIAL_MAX_DEPTH {
            Ok(expected)
        } else {
            Err(IetfSdJwtVcError::ProcessingLimitExceeded)
        },
    );
    for &(policy, limit) in envelope_policies {
        assert_envelope(
            &format!("{case}, envelope limit {limit}"),
            issuer,
            artifact,
            policy,
            if depth <= limit {
                Ok(expected)
            } else {
                Err(SdJwtEnvelopeError::ProcessingDepthExceeded)
            },
        );
    }
}

// Count the branch root, each child array, and every leaf. Modest child
// widths keep the fixture focused on the total number of visited nodes.
fn branch_with_nodes(nodes: usize) -> Value {
    let mut remaining = below(nodes);
    let mut groups = Vec::new();
    while remaining > 0 {
        let leaves = below(remaining).min(LEAVES_PER_ARRAY);
        groups.push(Value::Array(vec![Value::Null; leaves]));
        remaining = remaining
            .checked_sub(above(leaves))
            .expect("fixture node count");
    }
    Value::Array(groups)
}

#[test]
fn signed_node_boundaries_count_both_sibling_branches() {
    let issuer = Issuer::new();
    let default = SdJwtProcessingPolicy::default();
    let clamped = SdJwtProcessingPolicy {
        max_nodes: usize::MAX,
        ..default
    };
    for limit in [DEFAULT_MAX_NODES, MAX_SD_JWT_PROCESSING_NODES] {
        for nodes in [below(limit), limit, above(limit)] {
            let branch_nodes = nodes
                .checked_sub(PAYLOAD_BASE_NODES)
                .expect("branch budget");
            let left = branch_nodes / 2;
            let right = branch_nodes.checked_sub(left).expect("right branch budget");
            let expected = claims(json!({
                "left": branch_with_nodes(left),
                "right": {"items": branch_with_nodes(below(right))}
            }));
            let artifact = issuer.sign(expected.clone());
            let case = format!("signed sibling branches with {nodes} nodes");
            assert_credential(
                &case,
                &issuer,
                &artifact,
                if nodes <= DEFAULT_MAX_NODES {
                    Ok(&expected)
                } else {
                    Err(IetfSdJwtVcError::ProcessingLimitExceeded)
                },
            );
            for (policy, limit) in [
                (default, DEFAULT_MAX_NODES),
                (clamped, MAX_SD_JWT_PROCESSING_NODES),
            ] {
                assert_envelope(
                    &case,
                    &issuer,
                    &artifact,
                    policy,
                    if nodes <= limit {
                        Ok(&expected)
                    } else {
                        Err(SdJwtEnvelopeError::ProcessingNodeLimitExceeded)
                    },
                );
            }
        }
    }
}

#[test]
fn signed_node_budget_accumulates_issuer_and_revealed_subtrees() {
    const SLOT_NODES: usize = 2; // The containing array and its digest placeholder.
    const DISCLOSED_LEAVES: usize = 64;
    let issuer = Issuer::new();
    let revealed = Value::Array(vec![Value::Bool(true); DISCLOSED_LEAVES]);
    let disclosure = create_array_element_disclosure(
        SALT,
        serde_json::from_value::<JsonValue>(revealed.clone()).expect("valid JSON fixture"),
    )
    .expect("encode node disclosure");
    let fixed_nodes = PAYLOAD_BASE_NODES
        .checked_add(SLOT_NODES)
        .and_then(|count| count.checked_add(above(DISCLOSED_LEAVES)))
        .expect("fixed validation nodes");
    for nodes in [
        below(DEFAULT_MAX_NODES),
        DEFAULT_MAX_NODES,
        above(DEFAULT_MAX_NODES),
    ] {
        let left = branch_with_nodes(nodes.checked_sub(fixed_nodes).expect("left branch budget"));
        let mut artifact = issuer.sign(claims(json!({
            "left": left,
            "right": [{"...": digest(&disclosure)}]
        })));
        let case = format!("issuer and revealed subtree with {nodes} validation nodes");
        let hidden = claims(json!({"left": left, "right": []}));
        assert_credential(&case, &issuer, &artifact, Ok(&hidden));
        assert_envelope(
            &case,
            &issuer,
            &artifact,
            SdJwtProcessingPolicy::default(),
            Ok(&hidden),
        );

        artifact.disclosures.push(disclosure.encoded().to_owned());
        let expected = claims(json!({"left": left, "right": [revealed]}));
        let within_limit = nodes <= DEFAULT_MAX_NODES;
        // Replacing the placeholder removes one node from the output. At
        // limit + 1 the final claims fit, but validation must still reject.
        assert_credential(
            &case,
            &issuer,
            &artifact,
            within_limit
                .then_some(&expected)
                .ok_or(IetfSdJwtVcError::ProcessingLimitExceeded),
        );
        assert_envelope(
            &case,
            &issuer,
            &artifact,
            SdJwtProcessingPolicy::default(),
            within_limit
                .then_some(&expected)
                .ok_or(SdJwtEnvelopeError::ProcessingNodeLimitExceeded),
        );
    }
}

#[test]
fn signed_disclosure_count_distinguishes_presentation_limit_from_commitment_count() {
    let issuer = Issuer::new();
    let disclosures: Vec<_> = (0..above(MAX_SD_JWT_DISCLOSURES))
        .map(|value| {
            create_array_element_disclosure(
                SALT,
                serde_json::from_value::<JsonValue>(json!(value)).expect("valid JSON fixture"),
            )
            .expect("encode slot")
        })
        .collect();
    let placeholders: Vec<_> = disclosures
        .iter()
        .map(|disclosure| json!({"...": digest(disclosure)}))
        .collect();
    // Use the same signed payload for all cases. Unpresented commitments
    // remain hidden, even when the issuer commits to more than 256 slots.
    let mut artifact = issuer.sign(claims(json!({"items": placeholders})));
    for count in [
        below(MAX_SD_JWT_DISCLOSURES),
        MAX_SD_JWT_DISCLOSURES,
        above(MAX_SD_JWT_DISCLOSURES),
    ] {
        artifact.disclosures = disclosures
            .iter()
            .take(count)
            .rev()
            .map(|disclosure| disclosure.encoded().to_owned())
            .collect();
        let case = format!("{count} encoded disclosures presented in reverse order");
        let expected = claims(json!({"items": (0..count).collect::<Vec<_>>()}));
        let within_limit = count <= MAX_SD_JWT_DISCLOSURES;
        assert_credential(
            &case,
            &issuer,
            &artifact,
            within_limit
                .then_some(&expected)
                .ok_or(IetfSdJwtVcError::InvalidCompactFormat),
        );
        assert_envelope(
            &case,
            &issuer,
            &artifact,
            SdJwtProcessingPolicy::default(),
            within_limit
                .then_some(&expected)
                .ok_or(SdJwtEnvelopeError::TooManyDisclosures),
        );
    }
}

fn assert_sibling_duplicate(case: &str, issuer: &Issuer, artifact: &SdJwtArtifact) {
    assert_credential(
        case,
        issuer,
        artifact,
        Err(IetfSdJwtVcError::InvalidSdClaim),
    );
    assert_envelope(
        case,
        issuer,
        artifact,
        SdJwtProcessingPolicy::default(),
        Err(SdJwtEnvelopeError::DuplicateDigest),
    );
}

#[test]
fn signed_sibling_branches_reject_duplicate_commitments_before_leaf_disclosure() {
    let issuer = Issuer::new();
    let object_leaf = create_object_property_disclosure(
        SALT,
        "leaf",
        serde_json::from_value::<JsonValue>(json!(7)).expect("valid JSON fixture"),
    )
    .expect("encode object leaf");
    let array_leaf = create_array_element_disclosure(
        SALT,
        serde_json::from_value::<JsonValue>(json!(7)).expect("valid JSON fixture"),
    )
    .expect("encode array leaf");
    let object_digest = digest(&object_leaf);
    let left_tree = json!({"_sd": [object_digest]});
    let left = create_object_property_disclosure(
        SALT,
        "left",
        serde_json::from_value::<JsonValue>(left_tree.clone()).expect("valid JSON fixture"),
    )
    .expect("encode left");
    let distinct_right = create_array_element_disclosure(
        SALT,
        serde_json::from_value::<JsonValue>(json!([{"...": digest(&array_leaf)}]))
            .expect("valid JSON fixture"),
    )
    .expect("encode right with an independent commitment");
    let mut control = issuer.sign(claims(json!({
        "_sd": [digest(&left)],
        "right": [{"...": digest(&distinct_right)}]
    })));
    control.disclosures = vec![
        array_leaf.encoded().to_owned(),
        object_leaf.encoded().to_owned(),
        distinct_right.encoded().to_owned(),
        left.encoded().to_owned(),
    ];
    let expected = claims(json!({"left": {"leaf": 7}, "right": [[7]]}));
    assert_credential(
        "distinct sibling commitments",
        &issuer,
        &control,
        Ok(&expected),
    );
    assert_envelope(
        "distinct sibling commitments",
        &issuer,
        &control,
        SdJwtProcessingPolicy::default(),
        Ok(&expected),
    );

    let right_tree = json!([{"...": object_digest}]);
    let right = create_array_element_disclosure(
        SALT,
        serde_json::from_value::<JsonValue>(right_tree.clone()).expect("valid JSON fixture"),
    )
    .expect("encode right");
    let issuer_duplicate = issuer.sign(claims(json!({"left": left_tree, "right": [right_tree]})));
    assert_sibling_duplicate("two issuer-visible siblings", &issuer, &issuer_duplicate);

    let mut mixed = issuer.sign(claims(json!({
        "left": left_tree,
        "right": [{"...": digest(&right)}]
    })));
    let expected = claims(json!({"left": {}, "right": []}));
    assert_credential("second sibling hidden", &issuer, &mixed, Ok(&expected));
    assert_envelope(
        "second sibling hidden",
        &issuer,
        &mixed,
        SdJwtProcessingPolicy::default(),
        Ok(&expected),
    );
    mixed.disclosures.push(right.encoded().to_owned());
    assert_sibling_duplicate("issuer sibling and revealed sibling", &issuer, &mixed);

    let mut revealed = issuer.sign(claims(json!({
        "_sd": [digest(&left)],
        "right": [{"...": digest(&right)}]
    })));
    for (parent, expected) in [
        (&left, claims(json!({"left": {}, "right": []}))),
        (&right, claims(json!({"right": [[]]}))),
    ] {
        revealed.disclosures = vec![parent.encoded().to_owned()];
        assert_credential("one sibling revealed", &issuer, &revealed, Ok(&expected));
        assert_envelope(
            "one sibling revealed",
            &issuer,
            &revealed,
            SdJwtProcessingPolicy::default(),
            Ok(&expected),
        );
    }
    for order in [[&left, &right], [&right, &left]] {
        revealed.disclosures = order
            .into_iter()
            .map(|parent| parent.encoded().to_owned())
            .collect();
        assert_sibling_duplicate("both sibling subtrees revealed", &issuer, &revealed);
    }
}
