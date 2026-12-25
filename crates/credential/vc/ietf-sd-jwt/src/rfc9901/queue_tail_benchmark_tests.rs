// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used)]

use reallyme_ssi_proto::generated::json::JsonValue;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;
use std::hint::black_box;
#[cfg(not(target_arch = "wasm32"))]
use std::time::Instant;

use serde_json::{json, Map, Value};

#[cfg(target_arch = "wasm32")]
use wasm_bindgen::{JsCast, JsValue};

use super::super::{
    verify_rfc9901_sd_jwt, verify_rfc9901_sd_jwt_with, IetfSdJwtTemporalPolicy, IetfSdJwtVcError,
    KbJwtVerifyParams, SdJwtArtifact,
};
use super::{disclosure_with_digest_prefix, hash, object, Issuer, FIXTURE_SALT, VERIFY_TIME};
use crate::process_disclosures::digest_queue_tests::process_with_uninstrumented_queue;
use envelopes_jwk::{Jwk, OkpJwk};
use reallyme_sd_jwt::{
    build_key_binding_jwt, create_array_element_disclosure, create_object_property_disclosure,
    serialize_sd_jwt_compact, serialize_sd_jwt_kb_compact, KeyBindingJwtBuildOptions,
};
use zeroize::Zeroizing;

const WARMUP: usize = 256;
const SAMPLES: usize = 2048;
const ISSUER_PUBLIC_KEY: &str = "6kpsY-KcUgq-9VB7Ey7F-ZVHdq6-vnuSQh7qaRRG0iw";
const HOLDER_PUBLIC_KEY: &str = "Zr5-Myx6RTMyvZ0Kf32wVfXF7xoGraZtmLOftoEMRzo";
const AUDIENCE: &str = "https://verifier.example";
const NONCE: &str = "wallet-benchmark-transaction";
const MAX_BINDING_AGE: u64 = 60;
const WALLET_GROUPS: [&str; 8] = [
    "identity",
    "residence",
    "licenses",
    "affiliations",
    "qualifications",
    "authorizations",
    "entitlements",
    "account_attributes",
];

#[derive(Clone, Copy)]
enum Case {
    Flat4,
    Flat32,
    Reverse16,
    Wide128,
    Wide256,
    Stalled255,
    HolderWide128,
    HolderWide256,
}

impl Case {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "flat-4" => Some(Self::Flat4),
            "flat-32" => Some(Self::Flat32),
            "reverse-16" => Some(Self::Reverse16),
            "wide-128" => Some(Self::Wide128),
            "wide-256" => Some(Self::Wide256),
            "stalled-255" => Some(Self::Stalled255),
            "holder-wide-128" => Some(Self::HolderWide128),
            "holder-wide-256" => Some(Self::HolderWide256),
            _ => None,
        }
    }

    fn holder_bound(self) -> bool {
        matches!(self, Self::HolderWide128 | Self::HolderWide256)
    }

    fn stalled(self) -> bool {
        matches!(self, Self::Stalled255)
    }
}

#[derive(Clone, Copy)]
enum Scheduler {
    Retry,
    Queue,
}

impl Scheduler {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "retry" => Some(Self::Retry),
            "queue" => Some(Self::Queue),
            _ => None,
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
#[ignore = "requires the isolated SD-JWT benchmark runner"]
fn benchmark_isolated_scheduler() {
    let mode = env("SD_JWT_BENCH_MODE").expect("benchmark mode");
    if mode == "prepare" {
        // wasm-bindgen-test-runner generates its Node shim during execution.
        return;
    }
    let case_name = env("SD_JWT_BENCH_CASE").expect("benchmark case");
    let case = Case::parse(&case_name).expect("known benchmark case");
    let issuer = fixture_signer(7, ISSUER_PUBLIC_KEY);
    let holder = case
        .holder_bound()
        .then(|| fixture_signer(11, HOLDER_PUBLIC_KEY));
    if mode == "fixture" {
        report(
            "FIXTURE",
            &json!({
                "case": case_name,
                "compact": signed_fixture(&issuer, holder.as_ref(), case),
            }),
        );
        return;
    }
    assert_eq!(mode, "measure");
    let scheduler_name = env("SD_JWT_BENCH_SCHEDULER").expect("scheduler");
    let scheduler = Scheduler::parse(&scheduler_name).expect("known scheduler");
    let compact = env("SD_JWT_BENCH_INPUT").expect("signed benchmark input");
    let artifact = SdJwtArtifact::from_compact(&compact).expect("parse benchmark input");
    let options = IetfSdJwtTemporalPolicy::new(VERIFY_TIME);
    let run = || {
        let result = match scheduler {
            Scheduler::Retry => verify_rfc9901_sd_jwt(
                black_box(&artifact),
                &issuer.jwk,
                &issuer.public,
                &options,
                holder.as_ref().map(binding_options),
            ),
            Scheduler::Queue => verify_rfc9901_sd_jwt_with(
                black_box(&artifact),
                &issuer.jwk,
                &issuer.public,
                &options,
                holder.as_ref().map(binding_options),
                process_with_uninstrumented_queue,
            ),
        };
        let valid = if case.stalled() {
            matches!(&result, Err(IetfSdJwtVcError::DisclosureDigestMismatch))
        } else {
            result.is_ok()
        };
        drop(black_box(result));
        assert!(valid, "unexpected verification outcome");
    };

    let clock = Clock::new();
    let mut samples = Vec::new();
    assert!(samples.try_reserve_exact(SAMPLES).is_ok());
    let linear_start = linear_bytes();
    for _ in 0..WARMUP {
        run();
    }
    for _ in 0..SAMPLES {
        let start = clock.microseconds();
        run();
        samples.push(clock.microseconds() - start);
    }
    let linear_peak = linear_bytes();
    let rss_peak = peak_rss_bytes();
    assert!(samples
        .iter()
        .all(|sample| sample.is_finite() && *sample >= 0.0));
    samples.sort_by(f64::total_cmp);
    let percentile = |percentage: usize| {
        let rank = SAMPLES
            .checked_mul(percentage)
            .and_then(|value| value.checked_add(99))
            .and_then(|value| (value / 100).checked_sub(1))
            .expect("nearest-rank percentile");
        *samples.get(rank).expect("valid percentile position")
    };
    report(
        "RESULT",
        &json!({
            "case": case_name,
            "scheduler": scheduler_name,
            "samples": SAMPLES,
            "p50_us": percentile(50),
            "p95_us": percentile(95),
            "p99_us": percentile(99),
            "linear_start_bytes": linear_start,
            "linear_peak_bytes": linear_peak,
            "rss_peak_bytes": rss_peak,
        }),
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn wallet_benchmark_corpus_requires_holder_binding() {
    let issuer = fixture_signer(7, ISSUER_PUBLIC_KEY);
    let holder = fixture_signer(11, HOLDER_PUBLIC_KEY);
    for case in [Case::HolderWide128, Case::HolderWide256] {
        let compact = signed_fixture(&issuer, Some(&holder), case);
        let mut artifact = SdJwtArtifact::from_compact(&compact).expect("parse fixture");
        let temporal = IetfSdJwtTemporalPolicy::new(VERIFY_TIME);
        let retry = verify_rfc9901_sd_jwt(
            &artifact,
            &issuer.jwk,
            &issuer.public,
            &temporal,
            Some(binding_options(&holder)),
        )
        .expect("verify the bound fixture with retries");
        let queue = verify_rfc9901_sd_jwt_with(
            &artifact,
            &issuer.jwk,
            &issuer.public,
            &temporal,
            Some(binding_options(&holder)),
            process_with_uninstrumented_queue,
        )
        .expect("verify the bound fixture with the queue");
        assert_eq!(retry.resolved_payload(), queue.resolved_payload());

        assert!(artifact.kb_jwt.take().is_some());
        assert!(
            ((verify_rfc9901_sd_jwt(
                &artifact,
                &issuer.jwk,
                &issuer.public,
                &temporal,
                Some(binding_options(&holder)),
            ))
            .err()
            .map(IdentityReason::from)
                == Some(IdentityReason::from(IetfSdJwtVcError::MissingKeyBinding)))
        );
    }
}

fn signed_fixture(issuer: &Issuer, holder: Option<&Issuer>, case: Case) -> String {
    let (roots, disclosures) = match case {
        Case::Flat4 | Case::Flat32 => {
            let count = if matches!(case, Case::Flat4) { 4 } else { 32 };
            let entries: Vec<_> = (0..count)
                .map(|slot| object(&format!("flat_{slot}"), json!(slot)))
                .collect();
            (entries.iter().map(hash).collect(), entries)
        }
        Case::Reverse16 => {
            let mut entries = Vec::new();
            let mut next: Option<String> = None;
            for prefix in b'A'..=b'P' {
                let claim = next
                    .as_ref()
                    .map_or_else(|| json!({"leaf": true}), |digest| json!({"_sd": [digest]}));
                let (disclosure, digest) = disclosure_with_digest_prefix(prefix, |salt| {
                    create_object_property_disclosure(
                        salt,
                        "branch",
                        serde_json::from_value::<JsonValue>(claim.clone())
                            .expect("valid JSON fixture"),
                    )
                });
                next = Some(digest);
                entries.push(disclosure);
            }
            (vec![next.expect("chain root")], entries)
        }
        Case::Wide128
        | Case::Wide256
        | Case::Stalled255
        | Case::HolderWide128
        | Case::HolderWide256 => {
            let parent_count = if matches!(case, Case::Wide128 | Case::HolderWide128) {
                4
            } else {
                8
            };
            let (mut leaves, mut parents) = (Vec::new(), Vec::new());
            assert!(parent_count <= WALLET_GROUPS.len());
            assert!(parents.try_reserve_exact(parent_count).is_ok());
            for (branch, group) in WALLET_GROUPS.iter().take(parent_count).enumerate() {
                let mut slots = Vec::new();
                for slot in 0..31 {
                    let value = if case.holder_bound() {
                        // Use synthetic attributes with wallet-like structure
                        // and no personal data in the replayable corpus.
                        json!({"attribute": slot, "value": group})
                    } else {
                        json!([branch, slot])
                    };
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
                            serde_json::from_value::<JsonValue>(value.clone())
                                .expect("valid JSON fixture"),
                        )
                        .expect("benchmark leaf")
                    };
                    slots.push(json!({"...": hash(&leaf)}));
                    leaves.push(leaf);
                }
                let name = claim_group(case, branch, group);
                parents.push(if branch == 0 {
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
                    object(&name, json!(slots))
                });
            }
            let roots = parents.iter().map(hash).collect();
            if case.stalled() {
                // The omitted parent's leaves remain in the presentation.
                let _ = parents.pop().expect("stalled branch");
            }
            leaves.extend(parents);
            (roots, leaves)
        }
    };
    let mut payload = Map::from_iter([
        ("iss".to_owned(), json!("https://issuer.example")),
        (
            "vct".to_owned(),
            json!("urn:example:isolated-scheduler-benchmark"),
        ),
        ("_sd".to_owned(), json!(roots)),
    ]);
    if let Some(holder) = holder {
        payload.insert("cnf".to_owned(), json!({"jwk": holder.jwk}));
        payload.insert("iat".to_owned(), json!(VERIFY_TIME));
    }
    let jwt = issuer.sign(&Value::Object(payload));
    let encoded: Vec<_> = disclosures
        .iter()
        .map(|item| item.encoded().to_owned())
        .collect();
    if let Some(holder) = holder {
        let binding = build_key_binding_jwt(
            &jwt,
            &encoded,
            &KeyBindingJwtBuildOptions {
                holder_jwk: &holder.jwk,
                holder_private_key: &holder.private,
                audience: AUDIENCE,
                nonce: NONCE,
                issued_at_unix: VERIFY_TIME,
            },
        )
        .expect("sign the presentation's key binding");
        serialize_sd_jwt_kb_compact(&jwt, &encoded, &binding).expect("bound benchmark fixture")
    } else {
        serialize_sd_jwt_compact(&jwt, &encoded).expect("bearer benchmark fixture")
    }
}

fn claim_group(case: Case, branch: usize, group: &str) -> String {
    if case.holder_bound() {
        group.to_owned()
    } else {
        format!("branch_{branch}")
    }
}

fn fixture_signer(seed: u8, public_key: &str) -> Issuer {
    // Callers supply matching public keys and distinct synthetic Ed25519 seeds.
    let public = codec_base64url::base64url_to_bytes(public_key).expect("fixture key");
    let jwk = Jwk::Okp(OkpJwk {
        kty: "OKP".to_owned(),
        crv: "Ed25519".to_owned(),
        x: public_key.to_owned(),
        alg: Some("EdDSA".to_owned()),
        kid: None,
        use_: None,
    });
    Issuer {
        jwk,
        public,
        private: Zeroizing::new(vec![seed; 32]),
    }
}

fn binding_options(holder: &Issuer) -> KbJwtVerifyParams<'_> {
    KbJwtVerifyParams {
        holder_jwk: &holder.jwk,
        holder_public_key: &holder.public,
        expected_audience: AUDIENCE,
        expected_nonce: NONCE,
        now_unix: VERIFY_TIME,
        max_iat_age_seconds: MAX_BINDING_AGE,
        max_future_iat_skew_seconds: 0,
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn env(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

#[cfg(target_arch = "wasm32")]
fn node_process() -> Option<JsValue> {
    js_sys::Reflect::get(&js_sys::global(), &JsValue::from_str("process")).ok()
}

#[cfg(target_arch = "wasm32")]
fn env(name: &str) -> Option<String> {
    let process = node_process()?;
    let env = js_sys::Reflect::get(&process, &JsValue::from_str("env")).ok()?;
    js_sys::Reflect::get(&env, &JsValue::from_str(name))
        .ok()?
        .as_string()
}

#[cfg(not(target_arch = "wasm32"))]
#[allow(clippy::print_stdout)]
fn report(kind: &str, value: &Value) {
    println!("SD_JWT_{kind} {value}");
}

#[cfg(target_arch = "wasm32")]
fn report(kind: &str, value: &Value) {
    wasm_bindgen_test::console_log!("SD_JWT_{kind} {value}");
}

#[cfg(not(target_arch = "wasm32"))]
struct Clock(Instant);

#[cfg(not(target_arch = "wasm32"))]
impl Clock {
    fn new() -> Self {
        Self(Instant::now())
    }
    fn microseconds(&self) -> f64 {
        self.0.elapsed().as_secs_f64() * 1_000_000.0
    }
}

#[cfg(target_arch = "wasm32")]
struct Clock {
    performance: JsValue,
    now: js_sys::Function,
}

#[cfg(target_arch = "wasm32")]
impl Clock {
    fn new() -> Self {
        let performance =
            js_sys::Reflect::get(&js_sys::global(), &JsValue::from_str("performance"))
                .expect("Node performance object");
        let now = js_sys::Reflect::get(&performance, &JsValue::from_str("now"))
            .expect("Node monotonic clock")
            .dyn_into()
            .expect("performance.now function");
        Self { performance, now }
    }
    fn microseconds(&self) -> f64 {
        self.now
            .call0(&self.performance)
            .expect("read monotonic clock")
            .as_f64()
            .expect("numeric clock")
            * 1_000.0
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn linear_bytes() -> Option<u64> {
    None
}

#[cfg(target_arch = "wasm32")]
fn linear_bytes() -> Option<u64> {
    let memory: js_sys::WebAssembly::Memory = wasm_bindgen::memory().dyn_into().ok()?;
    let buffer: js_sys::ArrayBuffer = memory.buffer().dyn_into().ok()?;
    Some(u64::from(buffer.byte_length()))
}

#[cfg(any(target_os = "linux", target_arch = "wasm32"))]
fn parse_peak_rss(status: &str) -> Option<u64> {
    // VmHWM measures the current executable's RSS. A child resource-usage
    // counter can include its launcher's resident memory across exec.
    let mut fields = status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))?
        .split_ascii_whitespace();
    let kibibytes = fields.next()?.parse::<u64>().ok()?;
    if fields.next()? != "kB" || fields.next().is_some() {
        return None;
    }
    kibibytes.checked_mul(1024)
}

#[cfg(target_os = "linux")]
fn peak_rss_bytes() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    parse_peak_rss(&status)
}

#[cfg(target_arch = "wasm32")]
fn peak_rss_bytes() -> Option<u64> {
    let process = node_process()?;
    let get_builtin: js_sys::Function =
        js_sys::Reflect::get(&process, &JsValue::from_str("getBuiltinModule"))
            .ok()?
            .dyn_into()
            .ok()?;
    let fs = get_builtin
        .call1(&process, &JsValue::from_str("node:fs"))
        .ok()?;
    let read_file: js_sys::Function = js_sys::Reflect::get(&fs, &JsValue::from_str("readFileSync"))
        .ok()?
        .dyn_into()
        .ok()?;
    let status = read_file
        .call2(
            &fs,
            &JsValue::from_str("/proc/self/status"),
            &JsValue::from_str("utf8"),
        )
        .ok()?
        .as_string()?;
    parse_peak_rss(&status)
}

#[cfg(not(any(target_os = "linux", target_arch = "wasm32")))]
fn peak_rss_bytes() -> Option<u64> {
    None
}
