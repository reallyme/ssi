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

struct RejectOutput;
impl std::io::Write for RejectOutput {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("rejected test output"))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
fn generated_registration_copies_clear_on_success_and_output_failure() {
    use reallyme_eudi_rp_registration::WalletRelyingParty;
    let mut value: serde_json::Value =
        serde_json::from_slice(include_bytes!("vectors/valid-ts5-wrp.json")).unwrap();
    value["tradeName"] = MARKER.into();
    value["services"][0]["serviceTradeName"] = MARKER.into();
    value["services"][0]["srvDescription"][0][0]["content"] = MARKER.into();
    value["services"][0]["intendedUses"][0]["purpose"][0]["content"] = MARKER.into();
    let input = serde_json::to_vec(&value).unwrap();
    let model = WalletRelyingParty::from_json(&input).unwrap();
    assert!(releases(|| drop(std::hint::black_box(MARKER.to_owned()))) > 0);
    assert_eq!(
        releases(|| {
            assert!(serde_json::to_writer(
                std::io::sink(),
                &reallyme_ssi_proto::generated::legacy_registration::LegacyWalletRelyingParty::from(
                    &model
                )
            )
            .is_ok());
        }),
        0
    );
    assert_eq!(
        releases(|| {
            assert!(serde_json::to_writer(
                RejectOutput,
                &reallyme_ssi_proto::generated::legacy_registration::LegacyWalletRelyingParty::from(
                    &model
                )
            )
            .is_err());
        }),
        0
    );
}
