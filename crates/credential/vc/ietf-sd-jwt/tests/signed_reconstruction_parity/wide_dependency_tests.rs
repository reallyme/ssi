// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_sd_jwt::{
    create_array_element_disclosure, create_object_property_disclosure, Disclosure,
    SdJwtProcessingPolicy, MAX_SD_JWT_DISCLOSURES,
};
use reallyme_ssi_proto::generated::json::JsonValue;
use serde_json::{json, Map, Value};

use super::super::{assert_credential, assert_envelope, below, claims, digest, Issuer, SALT};
use super::{assert_unreachable, disclosure_with_digest_prefix};

const ROOTED_BRANCHES: usize = 8;
const LEAVES_PER_BRANCH: usize = 32;
const HIDDEN_BRANCH_LEAVES: [u8; 2] = [0, 1];

#[test]
fn wide_signed_graph_stalls_on_unreachable_branch_near_disclosure_cap() {
    let issuer = Issuer::new();
    for width in [below(MAX_SD_JWT_DISCLOSURES), MAX_SD_JWT_DISCLOSURES] {
        let rooted_leaf_count = width
            .checked_sub(ROOTED_BRANCHES)
            .and_then(|count| count.checked_sub(HIDDEN_BRANCH_LEAVES.len()))
            .expect("leave room for parent and hidden disclosures");
        let leaves: Vec<Disclosure> = (0..rooted_leaf_count)
            .map(|value| {
                if value == 0 {
                    disclosure_with_digest_prefix(b'A', |salt| {
                        create_array_element_disclosure(
                            salt,
                            serde_json::from_value::<JsonValue>(json!(value))
                                .expect("valid JSON fixture"),
                        )
                    })
                    .0
                } else {
                    create_array_element_disclosure(
                        SALT,
                        serde_json::from_value::<JsonValue>(json!(value))
                            .expect("valid JSON fixture"),
                    )
                    .expect("encode leaf")
                }
            })
            .collect();
        assert_eq!(leaves.chunks(LEAVES_PER_BRANCH).len(), ROOTED_BRANCHES);

        let mut parents = Vec::with_capacity(ROOTED_BRANCHES);
        let mut reconstructed = Map::new();
        for (branch, group) in leaves.chunks(LEAVES_PER_BRANCH).enumerate() {
            let name = format!("branch_{branch}");
            let slots = array_slots(group);
            let parent = if branch == 0 {
                // Arrange at least one leaf before its parent in digest order
                // as well as in the descendant-first presentation below.
                disclosure_with_digest_prefix(b'Z', |salt| {
                    create_object_property_disclosure(
                        salt,
                        &name,
                        serde_json::from_value::<JsonValue>(json!(slots))
                            .expect("valid JSON fixture"),
                    )
                })
                .0
            } else {
                create_object_property_disclosure(
                    SALT,
                    &name,
                    serde_json::from_value::<JsonValue>(json!(slots)).expect("valid JSON fixture"),
                )
                .expect("encode branch")
            };
            parents.push(parent);

            let start = branch
                .checked_mul(LEAVES_PER_BRANCH)
                .expect("branch offset");
            let end = start.checked_add(group.len()).expect("branch end");
            reconstructed.insert(name, json!((start..end).collect::<Vec<_>>()));
        }

        let hidden: Vec<_> = HIDDEN_BRANCH_LEAVES
            .into_iter()
            .map(|index| {
                create_array_element_disclosure(
                    SALT,
                    serde_json::from_value::<JsonValue>(json!({"hidden": index}))
                        .expect("valid JSON fixture"),
                )
                .expect("encode hidden leaf")
            })
            .collect();
        let hidden_parent = create_object_property_disclosure(
            SALT,
            "hidden_branch",
            serde_json::from_value::<JsonValue>(json!(array_slots(&hidden)))
                .expect("valid JSON fixture"),
        )
        .expect("encode hidden branch");
        let commitments: Vec<_> = parents
            .iter()
            .chain(core::iter::once(&hidden_parent))
            .map(digest)
            .collect();
        let mut artifact = issuer.sign(claims(json!({"_sd": commitments})));
        let rooted: Vec<_> = leaves.iter().chain(&parents).collect();

        // The unpresented parent leaves two pending entries after all eight
        // authenticated branches have resolved. Reversing the wire order
        // also puts every visible parent before its leaves in the envelope.
        for reversed in [false, true] {
            let mut presented: Vec<_> = rooted.iter().copied().chain(&hidden).collect();
            if reversed {
                presented.reverse();
            }
            artifact.disclosures = presented
                .into_iter()
                .map(|disclosure| disclosure.encoded().to_owned())
                .collect();
            assert_eq!(artifact.disclosures.len(), width);
            let case = format!("wide signed graph with {width} disclosures, reversed={reversed}");
            assert_unreachable(&case, &issuer, &artifact);
        }

        // Restore reachability at the same presentation size by replacing
        // one hidden leaf with its parent. The other hidden leaf stays out.
        let visible_hidden_leaf = hidden.first().expect("first hidden leaf");
        artifact.disclosures = rooted
            .into_iter()
            .chain([visible_hidden_leaf, &hidden_parent])
            .map(|disclosure| disclosure.encoded().to_owned())
            .collect();
        assert_eq!(artifact.disclosures.len(), width);
        reconstructed.insert("hidden_branch".to_owned(), json!([{"hidden": 0}]));
        let expected = claims(Value::Object(reconstructed));
        let case = format!("restored wide signed graph with {width} disclosures");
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

fn array_slots(disclosures: &[Disclosure]) -> Vec<Value> {
    disclosures
        .iter()
        .map(|disclosure| json!({"...": digest(disclosure)}))
        .collect()
}
