// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Observe live initialized allocations before their allocator releases them.

#![cfg(not(target_arch = "wasm32"))]
#![allow(unsafe_code, clippy::unwrap_used)]

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};

const MARKER: &str = "private-cleanup-regression-83bd5f";
// Fixed protobuf vector for path, salt and value. Default index and empty proof are omitted.
const ENCODED: &str =
    "CgYvZmlyc3QSEAEBAQEBAQEBAQEBAQEBAQEaIXByaXZhdGUtY2xlYW51cC1yZWdyZXNzaW9uLTgzYmQ1Zg";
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
                || bytes
                    .windows(ENCODED.len())
                    .any(|window| window == ENCODED.as_bytes())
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
fn legacy_selection_and_key_binding_clear_all_early_and_late_failures() {
    use crypto_core::Algorithm;
    use crypto_dispatch::generate_keypair;
    use envelopes_jwk::{Jwk, OkpJwk};
    use identity_presentation_vp_sd_jwt::{
        build_sd_jwt_presentation, build_sd_jwt_presentation_with_kb_binding, KbJwtBindingInput,
        SdJwtVpError,
    };
    use reallyme_credential::committed::model::{
        ClaimOpening, CredentialAlgorithm, KeyAssurance, KeyReference, MerkleTreeInfo,
        PublicKeyRef, PublicKeyRepresentation, RawPublicKeySerialization, Signature,
        SubjectPrivateBundle,
    };
    fn key() -> PublicKeyRef {
        PublicKeyRef {
            alg: CredentialAlgorithm::Ed25519,
            reference: KeyReference::DidVerificationMethod("did:test:issuer#key".into()),
            public_key: PublicKeyRepresentation::Raw {
                serialization: RawPublicKeySerialization::FixedWidth,
                bytes: vec![2; 32],
            },
            assurance: KeyAssurance::None,
        }
    }
    let mut bundle = SubjectPrivateBundle {
        holder_key: None,
        envelope_hash: vec![9; 32],
        issuer_signature: Signature {
            verification_key: key(),
            raw_rs: vec![7; 64],
        },
        tree: MerkleTreeInfo { depth: 0, count: 1 },
        claims: vec![ClaimOpening {
            claim_path: "/first".into(),
            value: MARKER.as_bytes().to_vec(),
            salt: vec![1; 16],
            index: 0,
            merkle_path: Vec::new(),
        }],
    };
    let paths = vec!["/first".to_owned()];
    let missing = vec!["/first".to_owned(), "/missing".to_owned()];
    let issuer = format!("issuer.{MARKER}.signature");
    let (public, private) = generate_keypair(Algorithm::Ed25519).unwrap();
    let jwk = Jwk::Okp(OkpJwk {
        kty: "OKP".into(),
        crv: "Ed25519".into(),
        x: codec_base64url::bytes_to_base64url(&public),
        alg: Some("EdDSA".into()),
        kid: None,
        use_: None,
    });
    let nonce = MARKER.repeat(64);
    let binding = KbJwtBindingInput {
        nonce: &nonce,
        aud: "verifier.example",
        iat_unix: 1_750_000_000,
    };
    assert!(!format!("{binding:?}").contains(MARKER));
    assert!(releases(|| drop(MARKER.to_owned())) > 0);
    assert!(releases(|| drop(ENCODED.to_owned())) > 0);
    assert_eq!(
        releases(|| {
            let presentation = build_sd_jwt_presentation(&bundle, issuer.clone(), &paths).unwrap();
            assert_eq!(
                presentation.disclosures.first().map(String::as_str),
                Some(ENCODED)
            );
        }),
        0
    );
    assert_eq!(
        releases(|| assert!(
            ((build_sd_jwt_presentation(&bundle, issuer.clone(), &missing))
                .err()
                .map(IdentityReason::from)
                == Some(IdentityReason::from(SdJwtVpError::ClaimNotFound)))
        )),
        0
    );
    assert_eq!(
        releases(|| drop(
            build_sd_jwt_presentation_with_kb_binding(
                &bundle,
                issuer.clone(),
                &paths,
                &jwk,
                &private,
                binding.clone()
            )
            .unwrap()
        )),
        0
    );
    assert_eq!(
        releases(|| assert!(
            ((build_sd_jwt_presentation_with_kb_binding(
                &bundle,
                issuer.clone(),
                &paths,
                &jwk,
                &[],
                binding.clone()
            ))
            .err()
            .map(IdentityReason::from)
                == Some(IdentityReason::from(SdJwtVpError::Crypto)))
        )),
        0
    );
    assert_eq!(
        releases(|| assert!(
            ((build_sd_jwt_presentation_with_kb_binding(
                &bundle,
                issuer.clone(),
                &paths,
                &jwk,
                &private,
                KbJwtBindingInput {
                    nonce: &nonce,
                    aud: "",
                    iat_unix: 1
                }
            ))
            .err()
            .map(IdentityReason::from)
                == Some(IdentityReason::from(SdJwtVpError::Crypto)))
        )),
        0
    );
    bundle.envelope_hash.clear();
    assert_eq!(
        releases(|| assert!(
            ((build_sd_jwt_presentation(&bundle, issuer.clone(), &paths))
                .err()
                .map(IdentityReason::from)
                == Some(IdentityReason::from(SdJwtVpError::InvalidBundle)))
        )),
        0
    );
}
