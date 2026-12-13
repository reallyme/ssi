// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use std::sync::atomic::AtomicPtr;
static MARKER: AtomicPtr<u8> = AtomicPtr::new(std::ptr::null_mut());
static MARKER_LENGTH: AtomicUsize = AtomicUsize::new(0);
std::thread_local! {
    // Other test threads may use the same public fixtures. Observe only this
    // synchronous operation, keeping the borrowed marker alive for each read.
    static OBSERVE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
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
        if OBSERVE.try_with(std::cell::Cell::get).unwrap_or(false) {
            // SAFETY: This allocation is live, initialized, and exclusively
            // owned for deallocation; no bytes are inspected after release.
            let bytes = unsafe { std::slice::from_raw_parts(pointer, layout.size()) };
            // SAFETY: The sole observer test retains its original public-key
            // allocation unchanged until observation has stopped.
            let marker = unsafe {
                std::slice::from_raw_parts(MARKER.load(Relaxed), MARKER_LENGTH.load(Relaxed))
            };
            if bytes.windows(marker.len()).any(|window| window == marker) {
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
    OBSERVE.with(|observing| observing.set(true));
    operation();
    OBSERVE.with(|observing| observing.set(false));
    UNWIPED.load(Relaxed)
}

#[test]
fn issuer_certificate_and_key_copies_wipe_on_success_and_failure() {
    use super::{policy, Fixture, NOW, SUITES};
    use reallyme_mdoc::{validate_x5chain_issuer_auth_with_policy, MdocValidationProfile};
    for suite in SUITES {
        let fixture = Fixture::new(*suite);
        MARKER.store(fixture.public.as_ptr().cast_mut(), Relaxed);
        MARKER_LENGTH.store(fixture.public.len(), Relaxed);
        assert!(releases(|| drop(std::hint::black_box(fixture.public.to_vec()))) > 0);
        assert_eq!(
            releases(|| {
                let key = envelopes_x509::certificate_subject_public_key_info(
                    fixture.certificates.first().unwrap(),
                )
                .unwrap();
                let cloned = key.clone();
                drop(key);
                drop(cloned);
            }),
            0
        );
        for failure in 0..4 {
            assert_eq!(
                releases(|| {
                    let result =
                        validate_x5chain_issuer_auth_with_policy(
                            &fixture.document.issuer_signed.issuer_auth,
                            MdocValidationProfile::default(),
                            &policy(SUITES),
                            |suite, certificates, signed| {
                                let mut path = fixture.resolve(suite, certificates, signed);
                                match failure {
                                    1 => path.not_before_unix = NOW,
                                    2 => path.suite =
                                        reallyme_mdoc::MdocIssuerAuthenticationSuite::Unspecified
                                            .into(),
                                    3 => path.public_key_sec1 = vec![4; 65].into(),
                                    _ => {}
                                }
                                Some(path)
                            },
                        );
                    assert_eq!(result.is_ok(), failure == 0);
                    drop(result);
                }),
                0,
                "suite {suite:?}, failure {failure}"
            );
        }
        MARKER.store(std::ptr::null_mut(), Relaxed);
        MARKER_LENGTH.store(0, Relaxed);
    }
}
