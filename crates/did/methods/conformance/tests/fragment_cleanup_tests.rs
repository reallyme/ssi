// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Observe live initialized allocations before their allocator releases them.

#![cfg(not(target_arch = "wasm32"))]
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

#[test]
fn fragment_encoding_preserves_bytes_and_wipes_every_output_allocation() {
    use reallyme_did_method_ebsi::{
        dereference_did_ebsi_document, parse_and_validate_did_ebsi_document_for_state,
        DidEbsiDocumentLimits, DidEbsiDocumentState,
    };
    use reallyme_did_method_web::{
        dereference_did_web_document, parse_and_validate_did_web_document, parse_did_web,
        DidWebDocumentLimits,
    };
    assert!(releases(|| drop(std::hint::black_box(MARKER.to_owned()))) > 0);
    let note = MARKER.repeat(64);
    let service = serde_json::json!({"id":"did:web:example.com#service", "type":"Example", "serviceEndpoint":"https://example.com/service", "note": note});
    let mut document = serde_json::json!({"id":"did:web:example.com", "service":[service.clone()]});
    let bytes = serde_json::to_vec(&document).unwrap();
    let parsed = parse_and_validate_did_web_document(
        &parse_did_web("did:web:example.com").unwrap(),
        &bytes,
        DidWebDocumentLimits::default(),
    )
    .unwrap();
    let expected = serde_json::to_vec(&service).unwrap();
    assert_eq!(
        releases(|| {
            let result =
                dereference_did_web_document(&parsed, "did:web:example.com#service").unwrap();
            assert_eq!(result.as_bytes(), expected.as_slice());
        }),
        0
    );
    const EBSI: &str = "did:ebsi:zub5ZZUfHLLptCduwEy8xRj";
    let service_id = format!("{EBSI}#service");
    let mut service = service;
    service
        .as_object_mut()
        .unwrap()
        .insert("id".to_owned(), service_id.clone().into());
    document
        .as_object_mut()
        .unwrap()
        .insert("id".to_owned(), EBSI.into());
    document
        .as_object_mut()
        .unwrap()
        .insert("@context".to_owned(), "https://www.w3.org/ns/did/v1".into());
    document
        .as_object_mut()
        .unwrap()
        .insert("service".to_owned(), serde_json::json!([service.clone()]));
    let bytes = serde_json::to_vec(&document).unwrap();
    let parsed = parse_and_validate_did_ebsi_document_for_state(
        EBSI,
        &bytes,
        DidEbsiDocumentLimits::default(),
        DidEbsiDocumentState::EffectivelyDeactivated,
    )
    .unwrap();
    let expected = serde_json::to_vec(&service).unwrap();
    assert_eq!(
        releases(|| {
            let result = dereference_did_ebsi_document(&parsed, &service_id).unwrap();
            assert_eq!(result.as_bytes(), expected.as_slice());
        }),
        0
    );
}
