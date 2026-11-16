// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Generated issuer-authentication owners clear complete and failed decodes.

#![cfg(not(target_arch = "wasm32"))]
#![cfg(feature = "generated")]
#![allow(unsafe_code, clippy::unwrap_used)]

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

fn check<M: buffa::Message + serde::de::DeserializeOwned>(wire: &[u8], json: &[u8]) {
    assert_eq!(
        releases(|| {
            drop(M::decode_from_slice(wire));
        }),
        0
    );
    assert_eq!(
        releases(|| {
            drop(serde_json::from_slice::<M>(json));
        }),
        0
    );
    let mut malformed = wire.to_vec();
    malformed.push(0x80);
    assert_eq!(
        releases(|| {
            assert!(M::decode_from_slice(&malformed).is_err());
        }),
        0
    );
    for end in 0..wire.len() {
        assert_eq!(
            releases(|| {
                drop(M::decode_from_slice(wire.get(..end).unwrap()));
            }),
            0
        );
    }
    let mut malformed_json = json.to_vec();
    assert_eq!(malformed_json.pop(), Some(b'}'));
    malformed_json.extend_from_slice(br#","iacaNotAfterUnix":[]}"#);
    assert_eq!(
        releases(|| {
            assert!(serde_json::from_slice::<M>(&malformed_json).is_err());
        }),
        0
    );
}

#[test]
fn generated_issuer_key_payload_and_chain_clear_on_every_decode_exit() {
    use buffa::Message;
    use reallyme_ssi_proto::generated::proto::identity::credential::v1::{
        MdocIssuerAuthenticationReceipt, MdocIssuerCertificatePathValidation,
    };
    assert!(releases(|| drop(std::hint::black_box(MARKER.to_owned()))) > 0);
    let mut path = MdocIssuerCertificatePathValidation::default();
    path.public_key_sec1 = MARKER.as_bytes().to_vec().into();
    check::<MdocIssuerCertificatePathValidation>(
        &path.encode_to_vec(),
        &serde_json::to_vec(&path).unwrap(),
    );
    let mut receipt = MdocIssuerAuthenticationReceipt::default();
    receipt.payload = MARKER.as_bytes().to_vec().into();
    receipt.x5chain_der.push(MARKER.as_bytes().to_vec().into());
    receipt.x5chain_der.push(MARKER.as_bytes().to_vec().into());
    check::<MdocIssuerAuthenticationReceipt>(
        &receipt.encode_to_vec(),
        &serde_json::to_vec(&receipt).unwrap(),
    );
}
