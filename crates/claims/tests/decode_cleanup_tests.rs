// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Observe live initialized allocations before their allocator releases them.

#![cfg(not(target_arch = "wasm32"))]
#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};

use reallyme_credential_claims::{redact_claim_values, ClaimValue};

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
fn partial_input_does_not_release_identifying_bytes() {
    // Prove that the observer catches ordinary releases and accepts wiping.
    assert!(releases(|| drop(std::hint::black_box(MARKER.to_owned()))) > 0);
    assert_eq!(
        releases(|| drop(zeroize::Zeroizing::new(MARKER.to_owned()))),
        0
    );
    let input = format!(r#"{{"{MARKER}":"value","next": }}"#);
    let mut rejected = false;
    assert_eq!(
        releases(|| {
            rejected =
                reallyme_credential_claims::claim_value_from_json_slice(input.as_bytes()).is_err();
        }),
        0
    );
    assert!(rejected);
    let value = MARKER.to_owned();
    assert_eq!(
        releases(move || {
            drop(reallyme_credential_claims::ClaimDate::new(value));
        }),
        0
    );
    let value = MARKER.to_owned();
    assert_eq!(
        releases(move || {
            drop(reallyme_credential_claims::ClaimDecimal::new(value));
        }),
        0
    );
    let value = MARKER.to_owned();
    assert_eq!(
        releases(move || {
            drop(reallyme_credential_claims::ClaimDateTime::new(value));
        }),
        0
    );

    let rows = |first| {
        ClaimValue::Object(BTreeMap::from([(
            "rows".to_owned(),
            ClaimValue::Array(vec![first, ClaimValue::Boolean(true)]),
        )]))
    };
    let source = rows(ClaimValue::String(MARKER.to_owned()));
    let paths = ["/claims/rows/0".to_owned()];
    let mut result = None;
    assert_eq!(
        releases(|| {
            result = Some(redact_claim_values(&source, &paths));
        }),
        0
    );
    assert_eq!(result, Some(Ok(rows(ClaimValue::Null))));
    assert_eq!(source, rows(ClaimValue::String(MARKER.to_owned())));
}
