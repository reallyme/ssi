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
fn resolved_and_unresolved_key_failures_clear_identifying_data() {
    use super::{verify_siop_id_token_jwt, SiopKeyResolver};
    use envelopes_jwk::{Jwk, OkpJwk};
    struct Resolver {
        resolve: bool,
    }
    impl SiopKeyResolver for Resolver {
        fn resolve(&self, _kid: Option<&str>) -> Option<(Jwk, Vec<u8>)> {
            if !self.resolve {
                return None;
            }
            let x = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
            Some((
                Jwk::Okp(OkpJwk {
                    kty: "OKP".to_owned(),
                    crv: "Ed25519".to_owned(),
                    x: x.to_owned(),
                    alg: None,
                    use_: None,
                    kid: Some(MARKER.to_owned()),
                }),
                codec_base64url::base64url_to_bytes(x).unwrap(),
            ))
        }
        fn is_authentication_method(&self, _subject_did: &str, _kid: &str) -> bool {
            false
        }
    }
    assert!(releases(|| drop(std::hint::black_box(MARKER.to_owned()))) > 0);
    let header = codec_base64url::bytes_to_base64url(
        format!(r#"{{"alg":"EdDSA","kid":"{MARKER}"}}"#).as_bytes(),
    );
    let token = format!("{header}.e30.AA");
    for resolve in [false, true] {
        assert_eq!(
            releases(|| {
                assert!(verify_siop_id_token_jwt(
                    &token,
                    &Resolver { resolve },
                    "aud",
                    "nonce",
                    123
                )
                .is_err());
            }),
            0
        );
    }
}
