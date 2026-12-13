// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::unwrap_used)]

use buffa::Message;
use reallyme_ssi_proto::generated::proto::identity::trust::federation::v1::{
    BuildFederationTrustChains, BuiltFederationTrustChains, EntityConfigurationHeader,
    FederationDiscoveryClaims,
};
use reallyme_ssi_proto::{GuardedBytes, GuardedJsonString};
use zeroize::Zeroizing;

use crate::jwt::{sign_compact_jwt, JwtSigner};
use crate::{OauthResult, Reason};

use super::{build_trust_chains, MAX_CHAIN_EDGES};
use crate::federation::ENTITY_STATEMENT_TYPE;

const LEAF: &str = "https://leaf.example/profile";
const FIRST: &str = "https://a.example";
const SECOND: &str = "https://b.example";
const ANCHOR: &str = "https://root.example";

struct SignatureFixture;
impl JwtSigner for SignatureFixture {
    fn algorithm(&self) -> &str {
        "ES256"
    }

    fn sign(&self, _bytes: &[u8]) -> OauthResult<Vec<u8>> {
        // These JWT-shaped records are used to exercise discovery only.
        // Authentication is performed after candidate assembly.
        Ok(vec![7; 64])
    }
}

fn statement(issuer: &str, subject: &str, hints: &[&str]) -> GuardedBytes {
    let claims = FederationDiscoveryClaims::default()
        .with_iss(issuer)
        .with_sub(subject)
        .with_authority_hints(
            hints
                .iter()
                .copied()
                .map(GuardedJsonString::from)
                .collect::<Vec<_>>(),
        );
    let header = EntityConfigurationHeader::default()
        .with_typ(ENTITY_STATEMENT_TYPE)
        .with_alg("ES256")
        .with_kid("key");
    let token = sign_compact_jwt(&header, &claims, &SignatureFixture).unwrap();
    GuardedBytes::from(token.as_str().as_bytes().to_vec())
}

fn request(
    configurations: Vec<GuardedBytes>,
    edges: Vec<GuardedBytes>,
) -> BuildFederationTrustChains {
    BuildFederationTrustChains::default()
        .with_subject_entity_id(LEAF)
        .with_trust_anchor_entity_ids(vec![ANCHOR.into()])
        .with_entity_configurations(configurations)
        .with_subordinate_statements(edges)
}

#[test]
fn builds_deterministic_anchor_paths_and_preserves_exact_statements_through_protobuf() {
    let leaf = statement(LEAF, LEAF, &[SECOND, FIRST]);
    let first = statement(FIRST, FIRST, &[ANCHOR, LEAF]);
    let second = statement(SECOND, SECOND, &[ANCHOR]);
    let root = statement(ANCHOR, ANCHOR, &[]);
    let leaf_by_first = statement(FIRST, LEAF, &[]);
    let leaf_by_second = statement(SECOND, LEAF, &[]);
    let first_by_anchor = statement(ANCHOR, FIRST, &[]);
    let second_by_anchor = statement(ANCHOR, SECOND, &[]);
    let cycle = statement(LEAF, FIRST, &[]);
    let collected = request(
        vec![second, root.clone(), first, leaf.clone()],
        vec![
            cycle,
            leaf_by_second.clone(),
            second_by_anchor.clone(),
            first_by_anchor.clone(),
            leaf_by_first.clone(),
        ],
    );
    let request_bytes = Zeroizing::new(collected.encode_to_vec());
    let decoded = BuildFederationTrustChains::decode(&mut request_bytes.as_slice()).unwrap();
    let result = build_trust_chains(&decoded).unwrap();
    let result_bytes = Zeroizing::new(result.encode_to_vec());
    let decoded_result = BuiltFederationTrustChains::decode(&mut result_bytes.as_slice()).unwrap();
    assert_eq!(decoded_result, result);
    assert_eq!(result.candidates.len(), 2);
    let mut candidates = result.candidates.iter();
    for expected in [
        [&leaf, &leaf_by_first, &first_by_anchor, &root],
        [&leaf, &leaf_by_second, &second_by_anchor, &root],
    ] {
        let candidate = candidates.next().unwrap();
        assert_eq!(candidate.trust_anchor_entity_id.as_ref(), ANCHOR);
        assert_eq!(candidate.statements.iter().collect::<Vec<_>>(), expected);
    }
}

#[test]
fn does_not_use_an_unhinted_edge_or_a_similar_anchor() {
    let configurations = vec![
        statement(LEAF, LEAF, &[FIRST]),
        statement(FIRST, FIRST, &["https://root.example/tenant"]),
        statement(ANCHOR, ANCHOR, &[]),
    ];
    let edges = vec![
        statement(FIRST, LEAF, &[]),
        statement(ANCHOR, FIRST, &[]),
        statement(ANCHOR, LEAF, &[]),
    ];
    assert!(build_trust_chains(&request(configurations, edges))
        .unwrap()
        .candidates
        .is_empty());
}

#[test]
fn discovery_projection_uses_the_literal_wire_claim_for_authority_hints() {
    let claims = FederationDiscoveryClaims::default().with_authority_hints(vec![ANCHOR.into()]);
    let encoded = Zeroizing::new(serde_json::to_vec(&claims).unwrap());
    let text = core::str::from_utf8(&encoded).unwrap();
    assert!(text.contains("\"authority_hints\""));
    assert!(!text.contains("\"authorityHints\""));
    let other = br#"{"iss":"https://leaf.example/profile","sub":"https://leaf.example/profile","authorityHints":["https://root.example"]}"#;
    let decoded: FederationDiscoveryClaims = serde_json::from_slice(other).unwrap();
    assert!(decoded.authority_hints.is_empty());
}

#[test]
fn rejects_ambiguous_statements_and_bounds_path_traversal() {
    let leaf = statement(LEAF, LEAF, &[ANCHOR]);
    let root = statement(ANCHOR, ANCHOR, &[]);
    let duplicate_root = request(vec![leaf.clone(), root.clone(), root.clone()], vec![]);
    assert_eq!(
        build_trust_chains(&duplicate_root).unwrap_err().reason(),
        Reason::InvalidMetadata
    );
    let edge = statement(ANCHOR, LEAF, &[]);
    let duplicate_edge = request(vec![leaf, root], vec![edge.clone(), edge]);
    assert_eq!(
        build_trust_chains(&duplicate_edge).unwrap_err().reason(),
        Reason::InvalidMetadata
    );

    let mut overlong = request(Vec::new(), Vec::new());
    let entities = core::iter::once(LEAF.to_owned())
        .chain((0..MAX_CHAIN_EDGES).map(|index| format!("https://authority{index}.example")))
        .chain(core::iter::once(ANCHOR.to_owned()))
        .collect::<Vec<_>>();
    for pair in entities.windows(2) {
        let [subordinate, superior] = <&[String; 2]>::try_from(pair).unwrap();
        overlong
            .entity_configurations
            .push(statement(subordinate, subordinate, &[superior]));
        overlong
            .subordinate_statements
            .push(statement(superior, subordinate, &[]));
    }
    overlong
        .entity_configurations
        .push(statement(ANCHOR, ANCHOR, &[]));
    assert_eq!(
        build_trust_chains(&overlong).unwrap_err().reason(),
        Reason::MetadataResponseTooLarge
    );
}
