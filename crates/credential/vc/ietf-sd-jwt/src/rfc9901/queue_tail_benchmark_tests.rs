// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used)]

use std::hint::black_box;
#[cfg(not(target_arch = "wasm32"))]
use std::time::Instant;

use serde_json::{json, Value};

#[cfg(target_arch = "wasm32")]
use wasm_bindgen::{JsCast, JsValue};

use super::super::{
    verify_rfc9901_sd_jwt, verify_rfc9901_sd_jwt_with, IetfSdJwtTemporalPolicy, IetfSdJwtVcError,
    SdJwtArtifact,
};
use super::{disclosure_with_digest_prefix, hash, object, Issuer, FIXTURE_SALT, VERIFY_TIME};
use crate::process_disclosures::digest_queue_tests::process_with_uninstrumented_queue;
use envelopes_jwk::{Jwk, OkpJwk};
use reallyme_sd_jwt::{
    create_array_element_disclosure, create_object_property_disclosure, serialize_sd_jwt_compact,
};
use zeroize::Zeroizing;

const WARMUP: usize = 256;
const SAMPLES: usize = 2048;
const PUBLIC_KEY: &str = "6kpsY-KcUgq-9VB7Ey7F-ZVHdq6-vnuSQh7qaRRG0iw";

#[derive(Clone, Copy)]
enum Case {
    Flat4,
    Flat32,
    Reverse16,
    Wide128,
    Wide256,
    Stalled255,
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
            _ => None,
        }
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
    let issuer = fixture_issuer();
    if mode == "fixture" {
        report(
            "FIXTURE",
            &json!({
                "case": case_name,
                "compact": signed_fixture(&issuer, case),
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
                None,
            ),
            Scheduler::Queue => verify_rfc9901_sd_jwt_with(
                black_box(&artifact),
                &issuer.jwk,
                &issuer.public,
                &options,
                None,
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
    let mut samples = Vec::with_capacity(SAMPLES);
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

fn signed_fixture(issuer: &Issuer, case: Case) -> String {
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
                    create_object_property_disclosure(salt, "branch", claim.clone())
                });
                next = Some(digest);
                entries.push(disclosure);
            }
            (vec![next.expect("chain root")], entries)
        }
        Case::Wide128 | Case::Wide256 | Case::Stalled255 => {
            let parent_count = if matches!(case, Case::Wide128) { 4 } else { 8 };
            let (mut leaves, mut parents) = (Vec::new(), Vec::with_capacity(parent_count));
            for branch in 0..parent_count {
                let mut slots = Vec::new();
                for slot in 0..31 {
                    let value = json!([branch, slot]);
                    let leaf = if branch == 0 && slot == 0 {
                        disclosure_with_digest_prefix(b'A', |salt| {
                            create_array_element_disclosure(salt, value.clone())
                        })
                        .0
                    } else {
                        create_array_element_disclosure(FIXTURE_SALT, value)
                            .expect("benchmark leaf")
                    };
                    slots.push(json!({"...": hash(&leaf)}));
                    leaves.push(leaf);
                }
                let name = format!("branch_{branch}");
                parents.push(if branch == 0 {
                    disclosure_with_digest_prefix(b'Z', |salt| {
                        create_object_property_disclosure(salt, &name, json!(slots))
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
    let jwt = issuer.sign(&json!({
        "iss": "https://issuer.example",
        "vct": "urn:example:isolated-scheduler-benchmark",
        "_sd": roots,
    }));
    serialize_sd_jwt_compact(
        &jwt,
        &disclosures
            .iter()
            .map(|item| item.encoded().to_owned())
            .collect::<Vec<_>>(),
    )
    .expect("compact signed benchmark fixture")
}

fn fixture_issuer() -> Issuer {
    // The public key corresponds to this fixed synthetic Ed25519 test seed.
    let public = codec_base64url::base64url_to_bytes(PUBLIC_KEY).expect("fixture key");
    let jwk = Jwk::Okp(OkpJwk {
        kty: "OKP".to_owned(),
        crv: "Ed25519".to_owned(),
        x: PUBLIC_KEY.to_owned(),
        alg: Some("EdDSA".to_owned()),
        kid: None,
        use_: None,
    });
    Issuer {
        jwk,
        public,
        private: Zeroizing::new(vec![7; 32]),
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
