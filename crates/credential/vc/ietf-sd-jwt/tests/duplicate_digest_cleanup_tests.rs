// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Observe live initialized allocations before their allocator releases them.

#![cfg(not(target_arch = "wasm32"))]
#![allow(unsafe_code, clippy::unwrap_used)]

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};

const MARKER: &str = "K3ZDzJRp7o6OQtnRbqRDSpli3XbkLyEPzsGhNe7Se0w";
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
fn duplicate_disclosure_digest_is_cleared_before_release() {
    use codec_base64url::bytes_to_base64url;
    use crypto_core::Algorithm;
    use crypto_dispatch::generate_keypair;
    use envelopes_jwk::{Jwk, OkpJwk};
    use envelopes_jwt::jwt::{encode_signed_jwt_with_header_options, JwtHeaderEncodeOptions};
    use identity_vc_ietf_sd_jwt::{
        verify_ietf_sd_jwt_vc, verify_rfc9901_sd_jwt, IetfSdJwtTemporalPolicy, IetfSdJwtVcError,
        SdJwtArtifact,
    };
    use serde_json::json;

    // Detect retirement of either the index key or the rejected duplicate.
    // The latter is created before the duplicate check and never enters the index.
    assert!(releases(|| drop(std::hint::black_box(MARKER.to_owned()))) > 0);
    let encoded = "WyJzYWx0IiwicHJpdmF0ZSIsImRpZ2VzdC1jbGVhbnVwLXJlZ3Jlc3Npb24iXQ";
    assert_eq!(
        bytes_to_base64url(crypto_sha2_256::digest(encoded.as_bytes()).as_bytes()),
        MARKER
    );
    let (public, private) = generate_keypair(Algorithm::Ed25519).unwrap();
    let jwk = Jwk::Okp(OkpJwk {
        kty: "OKP".into(),
        crv: "Ed25519".into(),
        x: bytes_to_base64url(&public),
        alg: Some("EdDSA".into()),
        kid: None,
        use_: None,
    });
    let payload = json!({"iss":"https://issuer.example", "_sd":[MARKER], "_sd_alg":"sha-256"});
    let jwt = encode_signed_jwt_with_header_options(
        &payload,
        &jwk,
        &private,
        &JwtHeaderEncodeOptions::new(Some("dc+sd-jwt".into())),
    )
    .unwrap();
    let artifact = SdJwtArtifact {
        issuer_signed_jwt: jwt,
        disclosures: vec![encoded.to_owned(), encoded.to_owned()],
        kb_jwt: None,
        records: Vec::new(),
    };
    let compact = artifact.to_compact().unwrap();
    let policy = IetfSdJwtTemporalPolicy::new(1_738_100_100);
    assert_eq!(
        releases(|| {
            assert!(
                ((verify_rfc9901_sd_jwt(&artifact, &jwk, &public, &policy, None))
                    .err()
                    .map(IdentityReason::from)
                    == Some(IdentityReason::from(IetfSdJwtVcError::InvalidDisclosure)))
            );
            assert!(
                ((verify_ietf_sd_jwt_vc(&compact, &jwk, &public, &policy))
                    .err()
                    .map(IdentityReason::from)
                    == Some(IdentityReason::from(IetfSdJwtVcError::InvalidDisclosure)))
            );
        }),
        0
    );
}
