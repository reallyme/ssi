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
fn element_projection_clears_partial_maps_arrays_and_duplicate_members() {
    use ciborium::value::Value;
    use reallyme_mdoc::{decode_mdoc_data_element_json, MdocEnvelopeError, MdocInvalidInputReason};
    assert!(releases(|| drop(std::hint::black_box(MARKER.to_owned()))) > 0);
    let first = (
        Value::Text(MARKER.to_owned()),
        Value::Text(MARKER.to_owned()),
    );
    let success = Value::Map(vec![first.clone()]);
    let cases = [
        (success.clone(), None),
        (
            Value::Map(vec![first.clone(), (Value::Integer(1.into()), Value::Null)]),
            Some(MdocInvalidInputReason::MalformedIssuerSignedItem),
        ),
        (
            Value::Map(vec![first.clone(), first]),
            Some(MdocInvalidInputReason::DuplicateCborMapKey),
        ),
        (
            Value::Array(vec![
                success,
                Value::Map(vec![(Value::Integer(1.into()), Value::Null)]),
            ]),
            Some(MdocInvalidInputReason::MalformedIssuerSignedItem),
        ),
    ];
    for (value, expected_error) in cases {
        let mut encoded = Vec::new();
        ciborium::ser::into_writer(&value, &mut encoded).unwrap();
        assert_eq!(
            releases(|| {
                match decode_mdoc_data_element_json(&encoded) {
                    Ok(projected) => {
                        assert!(expected_error.is_none());
                        assert_eq!(
                            projected
                                .as_value()
                                .get(MARKER)
                                .and_then(serde_json::Value::as_str),
                            Some(MARKER)
                        );
                        assert!(!format!("{projected:?}").contains(MARKER));
                    }
                    Err(error) => {
                        assert!(matches!(error, MdocEnvelopeError::InvalidInput(reason)
                            if Some(reason) == expected_error));
                    }
                }
            }),
            0
        );
    }
}
