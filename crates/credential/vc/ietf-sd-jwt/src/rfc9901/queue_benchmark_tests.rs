// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used, clippy::print_stdout)]
#![allow(
    unexpected_cfgs,
    reason = "allocation tracking is enabled explicitly in the benchmark build"
)]

use reallyme_ssi_proto::generated::json::JsonValue;
#[cfg(sd_jwt_benchmark_allocations)]
use stats_alloc::{Region, StatsAlloc, INSTRUMENTED_SYSTEM};
#[cfg(sd_jwt_benchmark_allocations)]
use std::alloc::System;
use std::hint::black_box;
#[cfg(not(sd_jwt_benchmark_allocations))]
use std::time::Instant;

use serde_json::{json, Value};

use super::super::{
    verify_rfc9901_sd_jwt, verify_rfc9901_sd_jwt_with, IetfSdJwtTemporalPolicy, IetfSdJwtVcError,
    SdJwtArtifact,
};
use super::{
    disclosure_with_digest_prefix, hash, object, Issuer, FIXTURE_SALT, ISSUER, VERIFY_TIME,
};
use crate::process_disclosures::digest_queue_tests::process_with_uninstrumented_queue;
use reallyme_sd_jwt::{
    create_array_element_disclosure, create_object_property_disclosure, Disclosure,
};

const BATCH_SIZE: u32 = 64;
#[cfg(not(sd_jwt_benchmark_allocations))]
const TIMING_BATCHES: usize = 25;

#[cfg(sd_jwt_benchmark_allocations)]
#[global_allocator]
static ALLOCATOR: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

#[test]
#[ignore = "opt-in signed verification benchmark"]
fn benchmark_signed_disclosure_schedulers() {
    let issuer = Issuer::new();
    let flat: Vec<_> = (0..4)
        .map(|index| object(&format!("flat_{index}"), json!(index)))
        .collect();
    let flat_roots = flat.iter().map(hash).collect::<Vec<_>>();
    compare_costs(
        &issuer,
        "flat-4",
        &json!({"iss": ISSUER, "_sd": flat_roots}),
        flat.iter(),
        false,
    );

    let mut chain = Vec::new();
    let mut next = None;
    for prefix in b'A'..=b'P' {
        let claim = next
            .as_ref()
            .map_or_else(|| json!({"leaf": true}), |digest| json!({"_sd": [digest]}));
        let (disclosure, digest) = disclosure_with_digest_prefix(prefix, |salt| {
            create_object_property_disclosure(
                salt,
                "branch",
                serde_json::from_value::<JsonValue>(claim.clone()).expect("valid JSON fixture"),
            )
        });
        next = Some(digest);
        chain.push(disclosure);
    }
    let root = next.expect("chain root");
    compare_costs(
        &issuer,
        "reverse-16",
        &json!({"iss": ISSUER, "_sd": [root]}),
        chain.iter(),
        false,
    );

    let mut parents = Vec::new();
    let mut leaves = Vec::new();
    for branch in 0..8 {
        let mut slots = Vec::new();
        for slot in 0..31 {
            let value = json!([branch, slot]);
            let leaf = if branch == 0 && slot == 0 {
                disclosure_with_digest_prefix(b'A', |salt| {
                    create_array_element_disclosure(
                        salt,
                        serde_json::from_value::<JsonValue>(value.clone())
                            .expect("valid JSON fixture"),
                    )
                })
                .0
            } else {
                create_array_element_disclosure(
                    FIXTURE_SALT,
                    serde_json::from_value::<JsonValue>(value.clone()).expect("valid JSON fixture"),
                )
                .expect("encode benchmark leaf")
            };
            slots.push(json!({"...": hash(&leaf)}));
            leaves.push(leaf);
        }
        let name = format!("branch_{branch}");
        let disclosure = if branch == 0 {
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
        parents.push(disclosure);
    }
    let roots = parents.iter().map(hash).collect::<Vec<_>>();
    let payload = json!({"iss": ISSUER, "_sd": roots});
    compare_costs(
        &issuer,
        "wide-256",
        &payload,
        leaves.iter().chain(&parents),
        false,
    );
    compare_costs(
        &issuer,
        "wide-stalled-255",
        &payload,
        leaves.iter().chain(parents.iter().take(7)),
        true,
    );
}

fn compare_costs<'a>(
    issuer: &Issuer,
    case: &str,
    payload: &Value,
    disclosures: impl IntoIterator<Item = &'a Disclosure>,
    stalled: bool,
) {
    let jwt = issuer.sign(payload);
    let encoded = disclosures
        .into_iter()
        .map(|disclosure| disclosure.encoded().to_owned())
        .collect::<Vec<_>>();
    let artifact = SdJwtArtifact {
        issuer_signed_jwt: jwt,
        disclosures: encoded,
        kb_jwt: None,
        records: Vec::new(),
    };
    let options = IetfSdJwtTemporalPolicy::new(VERIFY_TIME);
    let retries = || {
        verify_rfc9901_sd_jwt(
            black_box(&artifact),
            &issuer.jwk,
            &issuer.public,
            &options,
            None,
        )
    };
    let queue = || {
        verify_rfc9901_sd_jwt_with(
            black_box(&artifact),
            &issuer.jwk,
            &issuer.public,
            &options,
            None,
            process_with_uninstrumented_queue,
        )
    };
    match (retries(), queue()) {
        (Ok(a), Ok(b)) => {
            assert!(!stalled);
            assert_eq!(a.resolved_payload(), b.resolved_payload());
            assert_eq!(a.provided_disclosures(), b.provided_disclosures());
        }
        (
            Err(IetfSdJwtVcError::DisclosureDigestMismatch),
            Err(IetfSdJwtVcError::DisclosureDigestMismatch),
        ) => assert!(stalled),
        (a, b) => {
            assert_eq!(a.is_ok(), !stalled, "retry benchmark fixture: {a:?}");
            assert_eq!(b.is_ok(), !stalled, "queue benchmark fixture: {b:?}");
            // If both results were errors, require the exact rejection above.
            assert!(
                a.is_ok() && b.is_ok(),
                "unexpected benchmark errors: {a:?} {b:?}"
            );
        }
    }
    measure(case, retries, queue);
}

#[cfg(not(sd_jwt_benchmark_allocations))]
fn measure<T>(case: &str, retries: impl Fn() -> T, queue: impl Fn() -> T) {
    let time_batch = |run: &dyn Fn() -> T| {
        let start = Instant::now();
        for _ in 0..BATCH_SIZE {
            drop(black_box(run()));
        }
        start.elapsed().as_secs_f64() * 1_000_000.0 / f64::from(BATCH_SIZE)
    };

    let _ = time_batch(&retries);
    let _ = time_batch(&queue);
    let mut retry_samples = Vec::new();
    assert!(retry_samples.try_reserve_exact(TIMING_BATCHES).is_ok());
    let mut queue_samples = Vec::new();
    assert!(queue_samples.try_reserve_exact(TIMING_BATCHES).is_ok());
    for batch in 0..TIMING_BATCHES {
        if batch % 2 == 0 {
            retry_samples.push(time_batch(&retries));
            queue_samples.push(time_batch(&queue));
        } else {
            queue_samples.push(time_batch(&queue));
            retry_samples.push(time_batch(&retries));
        }
    }
    for (strategy, mut samples) in [("retry", retry_samples), ("queue", queue_samples)] {
        samples.sort_by(f64::total_cmp);
        let median = samples.get(TIMING_BATCHES / 2).expect("median batch");
        println!("{case},{strategy},{median:.2}");
    }
}

#[cfg(sd_jwt_benchmark_allocations)]
fn measure<T>(case: &str, retries: impl Fn() -> T, queue: impl Fn() -> T) {
    for (strategy, run) in [("retry", &retries as &dyn Fn() -> T), ("queue", &queue)] {
        for _ in 0..BATCH_SIZE {
            drop(black_box(run()));
        }
        let region = Region::new(ALLOCATOR);
        for _ in 0..BATCH_SIZE {
            drop(black_box(run()));
        }
        let change = region.change();
        // Report averages because randomized hash tables can change the
        // order of insertion and the split pattern of downstream maps.
        let mean = |total: usize| {
            f64::from(u32::try_from(total).expect("bounded benchmark total"))
                / f64::from(BATCH_SIZE)
        };
        println!(
            "{case},{strategy},{:.1},{:.1},{:.0}",
            mean(change.allocations),
            mean(change.reallocations),
            mean(change.bytes_allocated)
        );
    }
}
