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

use core::cell::Cell;
use reallyme_ssi_proto::generated::json::JsonValue;

use crypto_core::Algorithm;
use crypto_dispatch::generate_keypair;
use envelopes_jwk::{Jwk, OkpJwk};
use envelopes_jwt::jwt::{encode_signed_jwt_with_header_options, JwtHeaderEncodeOptions};
use reallyme_sd_jwt::{
    create_array_element_disclosure, create_object_property_disclosure, digest_disclosure,
    Disclosure, SdJwtHashAlgorithm,
};
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use super::{
    verify_rfc9901_sd_jwt, verify_rfc9901_sd_jwt_with, IetfSdJwtTemporalPolicy, IetfSdJwtVcError,
    SdJwtArtifact,
};
use crate::process_disclosures::digest_queue_tests::{
    process_with_counted_retries, process_with_digest_queue, HeapOperations,
};
use crate::sensitive::MAX_SD_JWT_DISCLOSURES;

#[path = "../../tests/signed_reconstruction_parity/digest_fixtures.rs"]
mod digest_fixtures;

use digest_fixtures::disclosure_with_digest_prefix;

const ISSUER: &str = "https://issuer.example";
const VERIFY_TIME: u64 = 1_738_100_100;
const FIXTURE_SALT: &str = "MDEyMzQ1Njc4OWFiY2RlZg";
const WIDE_BRANCHES: usize = 8;
const LEAVES_PER_BRANCH: usize = 31;

struct Issuer {
    jwk: Jwk,
    public: Vec<u8>,
    private: Zeroizing<Vec<u8>>,
}

#[derive(Debug, PartialEq, Eq)]
struct Work {
    retry_visits: usize,
    heap: HeapOperations,
}

impl Issuer {
    fn new() -> Self {
        let (public, private) = generate_keypair(Algorithm::Ed25519).expect("issuer key pair");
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

    fn sign(&self, payload: &Value) -> String {
        encode_signed_jwt_with_header_options(
            payload,
            &self.jwk,
            &self.private,
            &JwtHeaderEncodeOptions::new(Some("dc+sd-jwt".to_owned())),
        )
        .expect("sign fixture")
    }

    fn compare<'a>(
        &self,
        jwt: &str,
        disclosures: impl IntoIterator<Item = &'a Disclosure>,
        expected: Result<&Value, IetfSdJwtVcError>,
    ) -> Work {
        let artifact = SdJwtArtifact {
            issuer_signed_jwt: jwt.to_owned(),
            disclosures: disclosures
                .into_iter()
                .map(|item| item.encoded().to_owned())
                .collect(),
            kb_jwt: None,
            records: Vec::new(),
        };
        let policy = IetfSdJwtTemporalPolicy::new(VERIFY_TIME);
        let visits = Cell::new(0);
        let mut heap = HeapOperations::default();
        let public = verify_rfc9901_sd_jwt(&artifact, &self.jwk, &self.public, &policy, None);
        let retries = verify_rfc9901_sd_jwt_with(
            &artifact,
            &self.jwk,
            &self.public,
            &policy,
            None,
            |payload, disclosures| process_with_counted_retries(payload, disclosures, &visits),
        );
        let queued = verify_rfc9901_sd_jwt_with(
            &artifact,
            &self.jwk,
            &self.public,
            &policy,
            None,
            |payload, disclosures| process_with_digest_queue(payload, disclosures, &mut heap),
        );
        match expected {
            Ok(expected) => {
                let public = public.expect("public verification");
                assert_eq!(
                    &serde_json::to_value(public.resolved_payload())
                        .expect("serializable JSON fixture"),
                    expected
                );
                for verified in [
                    retries.expect("retry verification"),
                    queued.expect("queue verification"),
                ] {
                    assert_eq!(verified.payload(), public.payload());
                    assert_eq!(verified.resolved_payload(), public.resolved_payload());
                    assert_eq!(
                        verified.provided_disclosures(),
                        public.provided_disclosures()
                    );
                }
            }
            Err(expected) => {
                for error in [
                    public.expect_err("public verification must reject"),
                    retries.expect_err("retry verification must reject"),
                    queued.expect_err("queue verification must reject"),
                ] {
                    assert_eq!(
                        core::mem::discriminant(&error),
                        core::mem::discriminant(&expected),
                        "{error:?}, expected {expected:?}"
                    );
                }
            }
        }
        Work {
            retry_visits: visits.get(),
            heap,
        }
    }
}

#[test]
fn digest_queue_matches_first_typed_error_for_competing_signed_branches() {
    let issuer = Issuer::new();
    let decoy = hash(&object("hidden", json!("unpresented")));
    // Exercise every lexical permutation. The malformed child wins only
    // when the parent can authenticate it before both the child and the
    // independently reachable duplicate are visited in the first pass.
    for (parent_prefix, child_prefix, duplicate_prefix) in [
        (b'A', b'B', b'C'),
        (b'A', b'C', b'B'),
        (b'B', b'A', b'C'),
        (b'B', b'C', b'A'),
        (b'C', b'A', b'B'),
        (b'C', b'B', b'A'),
    ] {
        let (malformed, child_digest) = disclosure_with_digest_prefix(child_prefix, |salt| {
            create_object_property_disclosure(
                salt,
                "malformed",
                serde_json::from_value::<JsonValue>(json!({"_sd_alg": "sha-256"}))
                    .expect("valid JSON fixture"),
            )
        });
        let (parent, parent_digest) = disclosure_with_digest_prefix(parent_prefix, |salt| {
            create_object_property_disclosure(
                salt,
                "parent",
                serde_json::from_value::<JsonValue>(json!({"_sd": [child_digest]}))
                    .expect("valid JSON fixture"),
            )
        });
        let (duplicate, duplicate_digest) =
            disclosure_with_digest_prefix(duplicate_prefix, |salt| {
                create_object_property_disclosure(
                    salt,
                    "duplicate",
                    serde_json::from_value::<JsonValue>(json!({"items": [{"...": decoy}]}))
                        .expect("valid JSON fixture"),
                )
            });
        let jwt =
            issuer.sign(&json!({"iss": ISSUER, "_sd": [duplicate_digest, decoy, parent_digest]}));
        for presentation in [
            [&parent, &duplicate, &malformed],
            [&malformed, &duplicate, &parent],
        ] {
            let expected = if parent_prefix < child_prefix && child_prefix < duplicate_prefix {
                IetfSdJwtVcError::ReservedClaimKey
            } else {
                IetfSdJwtVcError::InvalidSdClaim
            };
            issuer.compare(&jwt, presentation, Err(expected));
        }
    }
}

#[test]
fn digest_queue_measures_wide_work_at_the_disclosure_cap() {
    let issuer = Issuer::new();
    let mut parents = Vec::new();
    assert!(parents.try_reserve_exact(WIDE_BRANCHES).is_ok());
    let mut leaves = Vec::with_capacity(MAX_SD_JWT_DISCLOSURES);
    let mut expected = Map::from_iter([("iss".to_owned(), json!(ISSUER))]);
    for branch in 0..WIDE_BRANCHES {
        let mut slots = Vec::new();
        assert!(slots.try_reserve_exact(LEAVES_PER_BRANCH).is_ok());
        let mut claims = Vec::new();
        assert!(claims.try_reserve_exact(LEAVES_PER_BRANCH).is_ok());
        for slot in 0..LEAVES_PER_BRANCH {
            let claim = json!([branch, slot]);
            let disclosure = if branch == 0 && slot == 0 {
                // Force a second pass regardless of the wire order.
                disclosure_with_digest_prefix(b'A', |salt| {
                    create_array_element_disclosure(
                        salt,
                        serde_json::from_value::<JsonValue>(claim.clone())
                            .expect("valid JSON fixture"),
                    )
                })
                .0
            } else {
                create_array_element_disclosure(
                    FIXTURE_SALT,
                    serde_json::from_value::<JsonValue>(claim.clone()).expect("valid JSON fixture"),
                )
                .expect("encode leaf")
            };
            slots.push(json!({"...": hash(&disclosure)}));
            leaves.push(disclosure);
            claims.push(claim);
        }
        let name = format!("branch_{branch}");
        let parent = if branch == 0 {
            disclosure_with_digest_prefix(b'Z', |salt| {
                create_object_property_disclosure(
                    salt,
                    &name,
                    serde_json::from_value::<JsonValue>(json!(slots)).expect("valid JSON fixture"),
                )
            })
            .0
        } else {
            object(&name, json!(slots))
        };
        parents.push(parent);
        expected.insert(name, Value::Array(claims));
    }
    let jwt =
        issuer.sign(&json!({"iss": ISSUER, "_sd": parents.iter().map(hash).collect::<Vec<_>>()}));
    let ordered = leaves.iter().chain(&parents);
    assert_eq!(ordered.clone().count(), MAX_SD_JWT_DISCLOSURES);
    let expected = Value::Object(expected);
    for presentation in [ordered.clone().collect::<Vec<_>>(), ordered.rev().collect()] {
        assert_eq!(
            issuer.compare(&jwt, presentation, Ok(&expected)),
            work(512, 256)
        );
    }

    // The final branch has 31 supplied leaves and an omitted parent.
    // The reachable branches finish before a third pass stalls.
    let rooted = parents
        .iter()
        .take(WIDE_BRANCHES.checked_sub(1).expect("branch count"));
    let stalled = leaves.iter().chain(rooted);
    for presentation in [stalled.clone().collect::<Vec<_>>(), stalled.rev().collect()] {
        assert_eq!(
            issuer.compare(
                &jwt,
                presentation,
                Err(IetfSdJwtVcError::DisclosureDigestMismatch)
            ),
            work(765, 224)
        );
    }
}

#[test]
fn digest_queue_measures_reverse_digest_chain_in_both_wire_orders() {
    let issuer = Issuer::new();
    let mut disclosures = Vec::new();
    let mut next_digest = None;
    let mut expected = json!({});
    for prefix in b'A'..=b'P' {
        let claim = next_digest
            .as_deref()
            .map_or_else(|| json!({"leaf": true}), |child| json!({"_sd": [child]}));
        let (disclosure, digest) = disclosure_with_digest_prefix(prefix, |salt| {
            create_object_property_disclosure(
                salt,
                "branch",
                serde_json::from_value::<JsonValue>(claim.clone()).expect("valid JSON fixture"),
            )
        });
        expected = if next_digest.is_none() {
            json!({"branch": {"leaf": true}})
        } else {
            json!({"branch": expected})
        };
        next_digest = Some(digest);
        disclosures.push(disclosure);
    }
    let jwt = issuer.sign(&json!({"iss": ISSUER, "_sd": [next_digest.expect("chain root")]}));
    expected
        .as_object_mut()
        .expect("root claims")
        .insert("iss".to_owned(), json!(ISSUER));
    for presentation in [
        disclosures.iter().collect::<Vec<_>>(),
        disclosures.iter().rev().collect(),
    ] {
        assert_eq!(
            issuer.compare(&jwt, presentation, Ok(&expected)),
            work(256, 16)
        );
    }
}

fn object(name: &str, value: Value) -> Disclosure {
    create_object_property_disclosure(
        FIXTURE_SALT,
        name,
        serde_json::from_value::<JsonValue>(value.clone()).expect("valid JSON fixture"),
    )
    .expect("encode object disclosure")
}

fn hash(disclosure: &Disclosure) -> String {
    digest_disclosure(disclosure.encoded(), SdJwtHashAlgorithm::Sha256).expect("hash disclosure")
}

fn work(retry_visits: usize, matched: usize) -> Work {
    Work {
        retry_visits,
        heap: HeapOperations {
            pushes: matched,
            pops: matched,
        },
    }
}
