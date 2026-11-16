// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use serde::de::{self, Deserialize, Deserializer, Visitor};
use std::alloc::{GlobalAlloc, Layout, System};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};

static SCRATCH: AtomicUsize = AtomicUsize::new(0);
static INITIALIZED: AtomicUsize = AtomicUsize::new(0);
static WIPED: AtomicBool = AtomicBool::new(false);
static REALLOCATED: AtomicBool = AtomicBool::new(false);

struct ObserveScratch;

#[global_allocator]
static ALLOCATOR: ObserveScratch = ObserveScratch;

// SAFETY: Allocation operations delegate to System with their original
// layouts. Only the scratch allocation observed by the visitor is inspected.
unsafe impl GlobalAlloc for ObserveScratch {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Forward the allocator's original layout unchanged.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if SCRATCH
            .compare_exchange(ptr.addr(), 0, Relaxed, Relaxed)
            .is_ok()
        {
            let len = INITIALIZED.load(Relaxed);
            if len <= layout.size() {
                // SAFETY: The visitor recorded this allocation's initialized
                // prefix. It is still live and exclusively held by the parser.
                let initialized = unsafe { std::slice::from_raw_parts(ptr, len) };
                WIPED.store(initialized.iter().all(|byte| *byte == 0), Relaxed);
            }
        }
        // SAFETY: The allocation and its layout came from System.
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if SCRATCH
            .compare_exchange(ptr.addr(), 0, Relaxed, Relaxed)
            .is_ok()
        {
            REALLOCATED.store(true, Relaxed);
        }
        // SAFETY: Forward the system allocation and valid allocator arguments.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

struct TrackedScratch;

impl<'de> Deserialize<'de> for TrackedScratch {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct ObserveCopiedString;
        impl Visitor<'_> for ObserveCopiedString {
            type Value = TrackedScratch;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an escaped JSON string")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                if value != "secret!" {
                    return Err(E::custom("unexpected test string"));
                }
                INITIALIZED.store(value.len(), Relaxed);
                SCRATCH.store(value.as_ptr().addr(), Relaxed);
                Ok(TrackedScratch)
            }
        }
        decoder.deserialize_str(ObserveCopiedString)
    }
}

fn assert_wiped() {
    assert_eq!(SCRATCH.load(Relaxed), 0);
    assert!(WIPED.swap(false, Relaxed));
    assert!(!REALLOCATED.swap(false, Relaxed));
}

#[test]
fn escaped_scratch_is_wiped_on_success_error_and_growth() {
    assert!(serde_json::from_str::<TrackedScratch>(r#""secret\u0021""#).is_ok());
    assert_wiped();

    // After the first string registers the allocation, an invalid continuation
    // leaves decoded bytes in that same buffer up to the point of failure.
    let malformed = br#"["secret\u0021","\nabc\x"]"#;
    assert!(serde_json::from_slice::<(TrackedScratch, String)>(malformed).is_err());
    assert_wiped();

    // Prefix the second string with an escape so it must use the scratch
    // buffer and exceed the first allocation rather than borrow from input.
    let long_tail = "x".repeat(1024);
    let growth = format!(r#"["secret\u0021","\n{long_tail}"]"#);
    for from_reader in [false, true] {
        let result = if from_reader {
            serde_json::from_reader::<_, (TrackedScratch, String)>(growth.as_bytes())
        } else {
            serde_json::from_str::<(TrackedScratch, String)>(&growth)
        };
        assert!(result.is_ok());
        assert_wiped();
    }
}
