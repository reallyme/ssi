// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Observe live initialized allocations before their allocator releases them.

#![cfg(not(target_arch = "wasm32"))]
#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};

const MARKER: &str = "private-cleanup-regression-83bd5f";
static OBSERVE: AtomicBool = AtomicBool::new(false);
static UNWIPED: AtomicUsize = AtomicUsize::new(0);
struct ObserveRelease;
#[global_allocator]
static ALLOCATOR: ObserveRelease = ObserveRelease;

// SAFETY: Requests use System with their unchanged layout and ownership.
// Every byte is initialized on allocation, including padding. Inspection occurs
// only while the allocation is live and exclusively owned for deallocation.
unsafe impl GlobalAlloc for ObserveRelease {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Forward the caller's valid allocation layout unchanged.
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            // SAFETY: System returned this writable allocation of layout.size().
            unsafe { pointer.write_bytes(0, layout.size()) };
        }
        pointer
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        if OBSERVE.load(Relaxed) {
            // SAFETY: This allocation is live, initialized, and exclusively
            // owned for deallocation; no bytes are inspected after release.
            let bytes = unsafe { std::slice::from_raw_parts(pointer, layout.size()) };
            if bytes
                .windows(MARKER.len())
                .any(|window| window == MARKER.as_bytes())
            {
                UNWIPED.fetch_add(1, Relaxed);
            }
        }
        // SAFETY: The original pointer/layout pair belongs to System.
        unsafe { System.dealloc(pointer, layout) };
    }
    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let Ok(next) = Layout::from_size_align(size, layout.align()) else {
            return std::ptr::null_mut();
        };
        // SAFETY: The new layout is validated above, and alloc initializes it.
        let replacement = unsafe { self.alloc(next) };
        if !replacement.is_null() {
            // SAFETY: Distinct live allocations do not overlap. Copy length
            // is bounded by both layouts; the old allocation remains owned.
            unsafe { std::ptr::copy_nonoverlapping(pointer, replacement, size.min(layout.size())) };
            // SAFETY: Retire the original allocation with its original layout.
            unsafe { self.dealloc(pointer, layout) };
        }
        replacement
    }
}

fn releases(operation: impl FnOnce()) -> usize {
    UNWIPED.store(0, Relaxed);
    OBSERVE.store(true, Relaxed);
    operation();
    OBSERVE.store(false, Relaxed);
    UNWIPED.load(Relaxed)
}

#[test]
#[allow(clippy::unwrap_used)]
fn generated_jwk_admission_clears_complete_and_failed_decodes() {
    use buffa::Message;
    use reallyme_credential_claims::{
        validate_public_key_representation, CredentialAlgorithm, PublicKeyRepresentation,
    };
    use reallyme_ssi_proto::generated::proto::identity::credential::v1::PublicJwkAdmission;

    assert!(releases(|| drop(std::hint::black_box(MARKER.to_owned()))) > 0);
    let prefix = format!(
        r#"{{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","kid":"{MARKER}""#
    );
    for (suffix, accepted) in [
        ("}", true),
        (r#", "key_ops":["verify"]}"#, true),
        (r#", "alg":"wrong"}"#, false),
        (r#", "x":null}"#, false),
        (r#", "key_ops":["verify",null]}"#, false),
        (r#", "key_ops":null}"#, false),
        (r#", "d":"private"}"#, false),
        (r#", "unknown":"value"}"#, false),
        (r#", "use": [}"#, false),
    ] {
        let representation =
            PublicKeyRepresentation::JwkJson(format!("{prefix}{suffix}").into_bytes());
        let mut actual = None;
        assert_eq!(
            releases(|| {
                actual = Some(
                    validate_public_key_representation(
                        CredentialAlgorithm::Ed25519,
                        &representation,
                    )
                    .is_ok(),
                );
            }),
            0,
            "{suffix}"
        );
        assert_eq!(actual, Some(accepted), "{suffix}");
    }
    let json = format!("{prefix}}}");
    // Generated binary fields and nested Value owners also wipe on partial
    // message failure, before an application adapter can install any wrapper.
    let parsed: PublicJwkAdmission = serde_json::from_str(&json).unwrap();
    let wire = parsed.encode_to_vec();
    for end in 0..=wire.len() {
        assert_eq!(
            releases(|| {
                drop(PublicJwkAdmission::decode_from_slice(
                    wire.get(..end).unwrap(),
                ));
            }),
            0
        );
    }
    let mut malformed = wire;
    malformed.push(0x80);
    assert_eq!(
        releases(|| {
            assert!(PublicJwkAdmission::decode_from_slice(&malformed).is_err());
        }),
        0
    );
    for end in 0..=json.len() {
        assert_eq!(
            releases(|| {
                drop(serde_json::from_slice::<PublicJwkAdmission>(
                    json.as_bytes().get(..end).unwrap(),
                ));
            }),
            0
        );
    }
}
