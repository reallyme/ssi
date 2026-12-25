// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_sd_jwt::{
    create_array_element_disclosure, create_object_property_disclosure, Disclosure,
    SdJwtEnvelopeError, SdJwtProcessingPolicy,
};
use reallyme_ssi_proto::generated::json::JsonValue;
use serde_json::{json, Value};

use identity_vc_ietf_sd_jwt::{IetfSdJwtVcError, SdJwtArtifact};

use super::{
    above, assert_credential, assert_envelope, claims, Issuer, CREDENTIAL_MAX_DEPTH, SALT,
};

#[path = "digest_fixtures.rs"]
mod digest_fixtures;
#[path = "wide_dependency_tests.rs"]
mod wide_dependency_tests;

use digest_fixtures::disclosure_with_digest_prefix;

const CHAIN_LENGTH: usize = 16;
const ORDERS: [PresentationOrder; 3] = [
    PresentationOrder::AncestorFirst,
    PresentationOrder::DescendantFirst,
    PresentationOrder::Interleaved,
];

#[test]
fn signed_long_chain_reconstructs_every_valid_prefix_in_each_order() {
    let issuer = Issuer::new();
    let (mut artifact, chain) = signed_chain(&issuer, CHAIN_LENGTH);
    for prefix in 0..=chain.len() {
        let expected = expected_claims(prefix);
        for order in ORDERS {
            artifact.disclosures = encoded_in_order(&chain, order, |index| index < prefix);
            let case = format!("signed chain prefix {prefix}, {order:?}");
            assert_credential(&case, &issuer, &artifact, Ok(&expected));
            assert_envelope(
                &case,
                &issuer,
                &artifact,
                SdJwtProcessingPolicy::default(),
                Ok(&expected),
            );
        }
    }
}

#[test]
fn signed_long_chain_rejects_descendants_without_their_ancestors() {
    let issuer = Issuer::new();
    let (mut artifact, chain) = signed_chain(&issuer, CHAIN_LENGTH);
    // Omitting the last link is a valid prefix because there is no descendant
    // left to authenticate. Exercise every other gap, including the root link.
    for (missing, _) in chain.iter().enumerate().take(chain.len().saturating_sub(1)) {
        for order in ORDERS {
            artifact.disclosures = encoded_in_order(&chain, order, |index| index != missing);
            assert_unreachable(
                &format!("signed chain missing link {missing}, {order:?}"),
                &issuer,
                &artifact,
            );
        }
    }

    let unrelated = create_array_element_disclosure(
        SALT,
        serde_json::from_value::<JsonValue>(json!("unregistered")).expect("valid JSON fixture"),
    )
    .expect("encode extra disclosure");
    artifact.disclosures = encoded_in_order(&chain, PresentationOrder::DescendantFirst, |_| true);
    artifact.disclosures.push(unrelated.encoded().to_owned());
    assert_unreachable(
        "complete signed chain followed by an unrelated disclosure",
        &issuer,
        &artifact,
    );
}

#[test]
fn signed_over_depth_chain_stalls_before_reconstruction_when_a_slot_is_unreachable() {
    let issuer = Issuer::new();
    let policy = SdJwtProcessingPolicy {
        max_depth: CREDENTIAL_MAX_DEPTH,
        ..SdJwtProcessingPolicy::default()
    };
    // The mixed chain uses an even number of links so its innermost
    // disclosure is an array element. Both scan orders encounter its
    // descendants before their parents.
    let (mut artifact, chain) = signed_chain(&issuer, above(above(CREDENTIAL_MAX_DEPTH)));
    artifact.disclosures = encoded_in_order(&chain, PresentationOrder::DescendantFirst, |_| true);
    assert_credential(
        "reachable over-depth chain",
        &issuer,
        &artifact,
        Err(IetfSdJwtVcError::ProcessingLimitExceeded),
    );
    assert_envelope(
        "reachable over-depth chain",
        &issuer,
        &artifact,
        policy,
        Err(SdJwtEnvelopeError::ProcessingDepthExceeded),
    );

    let unrooted = create_array_element_disclosure(
        SALT,
        serde_json::from_value::<JsonValue>(json!("unrooted sibling")).expect("valid JSON fixture"),
    )
    .expect("encode unrooted disclosure");
    artifact.disclosures.push(unrooted.encoded().to_owned());
    assert_credential(
        "over-depth chain with a stalled slot",
        &issuer,
        &artifact,
        Err(IetfSdJwtVcError::DisclosureDigestMismatch),
    );
    assert_envelope(
        "over-depth chain with a stalled slot",
        &issuer,
        &artifact,
        policy,
        Err(SdJwtEnvelopeError::UnmatchedDisclosure),
    );
}

#[derive(Clone, Copy, Debug)]
enum PresentationOrder {
    AncestorFirst,
    DescendantFirst,
    Interleaved,
}

fn encoded_in_order(
    chain: &[Disclosure],
    order: PresentationOrder,
    include: impl Fn(usize) -> bool,
) -> Vec<String> {
    let selected = chain
        .iter()
        .enumerate()
        .filter(|(index, _)| include(*index));
    let ordered: Vec<_> = match order {
        PresentationOrder::AncestorFirst => selected.collect(),
        PresentationOrder::DescendantFirst => selected.rev().collect(),
        PresentationOrder::Interleaved => selected
            .clone()
            .filter(|(index, _)| index % 2 == 1)
            .rev()
            .chain(selected.filter(|(index, _)| index % 2 == 0))
            .collect(),
    };
    ordered
        .into_iter()
        .map(|(_, disclosure)| disclosure.encoded().to_owned())
        .collect()
}

fn signed_chain(issuer: &Issuer, length: usize) -> (SdJwtArtifact, Vec<Disclosure>) {
    // Select one strictly increasing digest prefix for every link, starting
    // at the leaf. This makes digest-sorted acceptance visit descendants
    // before parents independent of presentation order.
    const PREFIXES: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    assert!(length > 0 && length <= PREFIXES.len() && length.is_multiple_of(2));
    let mut from_leaf = Vec::with_capacity(length);
    let mut child_digest = None;
    for (level, &prefix) in (0..length).rev().zip(PREFIXES) {
        let child = child_digest.as_deref();
        let (disclosure, commitment) = disclosure_with_digest_prefix(prefix, |salt| {
            if level % 2 == 0 {
                create_object_property_disclosure(
                    salt,
                    "branch",
                    serde_json::from_value::<JsonValue>(json!(["before", {"...": child.expect("object link has an array child")}, "after"])).expect("valid JSON fixture"),
                )
            } else {
                let value = match child {
                    Some(child) => json!({"level": level, "_sd": [child]}),
                    None => json!({"level": level, "marker": "leaf"}),
                };
                create_array_element_disclosure(
                    salt,
                    serde_json::from_value::<JsonValue>(value.clone()).expect("valid JSON fixture"),
                )
            }
        });
        child_digest = Some(commitment);
        from_leaf.push(disclosure);
    }
    from_leaf.reverse();
    let payload = claims(json!({"_sd": [child_digest.expect("chain has a root")]}));
    (issuer.sign(payload), from_leaf)
}

// Build the claims independently from the presentation encodings and the
// digest order. Missing trailing disclosures leave their cleartext siblings.
fn expected_claims(prefix: usize) -> Value {
    let mut child: Option<Value> = None;
    for level in (0..prefix).rev() {
        child = Some(if level % 2 == 0 {
            let items = match child {
                Some(child) => json!(["before", child, "after"]),
                None => json!(["before", "after"]),
            };
            json!({"branch": items})
        } else {
            match child {
                Some(mut child) => {
                    child
                        .as_object_mut()
                        .expect("object child")
                        .insert("level".to_owned(), json!(level));
                    child
                }
                None if prefix == CHAIN_LENGTH => json!({"level": level, "marker": "leaf"}),
                None => json!({"level": level}),
            }
        });
    }
    claims(child.unwrap_or_else(|| json!({})))
}

fn assert_unreachable(case: &str, issuer: &Issuer, artifact: &SdJwtArtifact) {
    assert_credential(
        case,
        issuer,
        artifact,
        Err(IetfSdJwtVcError::DisclosureDigestMismatch),
    );
    assert_envelope(
        case,
        issuer,
        artifact,
        SdJwtProcessingPolicy::default(),
        Err(SdJwtEnvelopeError::UnmatchedDisclosure),
    );
}
