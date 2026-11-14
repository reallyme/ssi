// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_sd_jwt::{
    create_array_element_disclosure, create_object_property_disclosure, Disclosure,
    SdJwtEnvelopeError, SdJwtProcessingPolicy,
};
use serde_json::{json, Value};

use identity_vc_ietf_sd_jwt::{IetfSdJwtVcError, SdJwtArtifact};

use super::{assert_credential, assert_envelope, claims, digest, Issuer, SALT};

#[path = "wide_dependency_tests.rs"]
mod wide_dependency_tests;

const CHAIN_LENGTH: usize = 16;
const MAX_FIXTURE_SALT_ATTEMPTS: u64 = 4096;
const ORDERS: [PresentationOrder; 3] = [
    PresentationOrder::AncestorFirst,
    PresentationOrder::DescendantFirst,
    PresentationOrder::Interleaved,
];

#[test]
fn signed_long_chain_reconstructs_every_valid_prefix_in_each_order() {
    let issuer = Issuer::new();
    let (mut artifact, chain) = signed_chain(&issuer);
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
    let (mut artifact, chain) = signed_chain(&issuer);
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

    let unrelated = create_array_element_disclosure(SALT, json!("unregistered"))
        .expect("encode extra disclosure");
    artifact.disclosures = encoded_in_order(&chain, PresentationOrder::DescendantFirst, |_| true);
    artifact.disclosures.push(unrelated.encoded().to_owned());
    assert_unreachable(
        "complete signed chain followed by an unrelated disclosure",
        &issuer,
        &artifact,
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

fn signed_chain(issuer: &Issuer) -> (SdJwtArtifact, Vec<Disclosure>) {
    let mut from_leaf = Vec::with_capacity(CHAIN_LENGTH);
    let mut child_digest = None;
    let digest_prefixes = b'A'..=b'P';
    assert_eq!(digest_prefixes.clone().count(), CHAIN_LENGTH);
    for (level, prefix) in (0..CHAIN_LENGTH).rev().zip(digest_prefixes) {
        let child = child_digest.as_deref();
        let (disclosure, commitment) = disclosure_with_digest_prefix(prefix, |salt| {
            if level % 2 == 0 {
                create_object_property_disclosure(
                    salt,
                    "branch",
                    json!(["before", {"...": child.expect("object link has an array child")}, "after"]),
                )
            } else {
                let value = match child {
                    Some(child) => json!({"level": level, "_sd": [child]}),
                    None => json!({"level": level, "marker": "leaf"}),
                };
                create_array_element_disclosure(salt, value)
            }
        });
        child_digest = Some(commitment);
        from_leaf.push(disclosure);
    }
    from_leaf.reverse();
    let payload = claims(json!({"_sd": [child_digest.expect("chain has a root")]}));
    (issuer.sign(payload), from_leaf)
}

// Control the digest sort order of the signed fixture so that a child is
// examined before its parent even when the verifier indexes by digest.
fn disclosure_with_digest_prefix(
    prefix: u8,
    create: impl Fn(&str) -> Result<Disclosure, SdJwtEnvelopeError>,
) -> (Disclosure, String) {
    (0..MAX_FIXTURE_SALT_ATTEMPTS)
        .find_map(|attempt| {
            let counter = (u128::from(prefix) << u64::BITS) | u128::from(attempt);
            let salt = codec_base64url::bytes_to_base64url(&counter.to_be_bytes());
            let disclosure = create(&salt).expect("encode fixture disclosure");
            let commitment = digest(&disclosure);
            commitment
                .starts_with(char::from(prefix))
                .then_some((disclosure, commitment))
        })
        .expect("find fixture digest with requested sort prefix")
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
