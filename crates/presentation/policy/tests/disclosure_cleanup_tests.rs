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
fn disclosure_protobuf_and_partial_results_clear_identifying_data() {
    use identity_presentation_vp_core::model::{Presentation, SdJwtVcPresentation};
    use reallyme_vp_policy::{extract_disclosed_claims, PredicateOperand};
    assert!(releases(|| drop(std::hint::black_box(MARKER.to_owned()))) > 0);
    let valid = identity_presentation_vp_core::opening::encode_opening(
        &reallyme_ssi_proto::generated::proto::identity::credential::v1::ClaimOpeningView {
            claim_path: MARKER,
            salt: b"salt",
            value: b"42",
            index: 0,
            merkle_path: Vec::new().into(),
        },
    )
    .unwrap();
    let mut truncated = codec_base64url::base64url_to_bytes(&valid).unwrap();
    truncated.pop();
    let invalid = codec_base64url::bytes_to_base64url(&truncated);
    for (disclosures, accepted) in [
        (vec![valid.clone()], true),
        (vec![valid.clone(), invalid], false),
    ] {
        let presentation = Presentation::SdJwtVc(Box::new(SdJwtVcPresentation {
            sd_jwt: String::new(),
            disclosures,
            kb_jwt: None,
            vct: None,
            envelope_hash: None,
        }));
        assert_eq!(
            releases(|| {
                let result = extract_disclosed_claims(&presentation);
                assert_eq!(result.is_ok(), accepted);
                if let Ok(claims) = result {
                    assert!(claims.iter().all(|claim| claim.claim_path == MARKER));
                    assert!(claims
                        .iter()
                        .all(|claim| !format!("{claim:?}").contains(MARKER)));
                    let mut clone = claims.first().unwrap().clone();
                    clone.operand = PredicateOperand::Set(vec![MARKER.as_bytes().to_vec()]);
                }
            }),
            0
        );
    }
}
