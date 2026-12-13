// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Inspect initialized allocator storage while it is still live at release.

#![cfg(all(feature = "mdoc-crypto", not(target_arch = "wasm32")))]
#![allow(unsafe_code, clippy::unwrap_used)]

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};

use buffa::Message;

use reallyme_cose::{
    cose_key_from_signature_public_bytes, cose_key_to_vec,
    cose_sign1_detached_with_signature_algorithm, Algorithm, CoseSignatureAlgorithm,
};
use reallyme_mdoc::{
    build_device_authentication_cbor, validate_device_auth, DeviceAuthenticationInput,
    DeviceAuthenticationValidationInput, MdocDeviceAuthenticationEvidence,
    MdocDeviceAuthenticationVerificationInput, MdocEnvelopeError,
};
use zeroize::Zeroizing;

const IDENTIFYING_TEXT: &str = "private-device-authentication-test-marker";
static OBSERVING: AtomicBool = AtomicBool::new(false);
static UNWIPED_RELEASES: AtomicUsize = AtomicUsize::new(0);

struct ObserveRelease;
#[global_allocator]
static ALLOCATOR: ObserveRelease = ObserveRelease;

fn inspect(pointer: *mut u8, length: usize) {
    if OBSERVING.load(Relaxed) {
        // SAFETY: This allocator initializes every byte on allocation and
        // growth. The original allocation remains exclusively live until the
        // caller below returns it to System with its original layout.
        let initialized = unsafe { std::slice::from_raw_parts(pointer, length) };
        if initialized
            .windows(IDENTIFYING_TEXT.len())
            .any(|window| window == IDENTIFYING_TEXT.as_bytes())
        {
            UNWIPED_RELEASES.fetch_add(1, Relaxed);
        }
    }
}

// SAFETY: All allocations preserve System's pointer alignment and ownership.
// Initializing padding permits defined byte observations at deallocation;
// reallocation copies only the live old prefix into a disjoint new allocation.
unsafe impl GlobalAlloc for ObserveRelease {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Forward the caller's valid, nonzero allocation layout.
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            // SAFETY: The fresh allocation uniquely owns layout.size() bytes.
            unsafe { pointer.write_bytes(0, layout.size()) };
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        inspect(pointer, layout.size());
        // SAFETY: Return the original System pointer and its exact layout.
        unsafe { System.dealloc(pointer, layout) };
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let Ok(next_layout) = Layout::from_size_align(new_size, layout.align()) else {
            return std::ptr::null_mut();
        };
        // SAFETY: The replacement has a valid layout and is disjoint from the
        // still-live original. Failure leaves original ownership unchanged.
        let replacement = unsafe { self.alloc(next_layout) };
        if !replacement.is_null() {
            // SAFETY: Both allocations are live and disjoint; the copy fits
            // both layouts. Remaining replacement bytes are already zeroed.
            unsafe {
                std::ptr::copy_nonoverlapping(pointer, replacement, layout.size().min(new_size))
            };
            // SAFETY: Ownership transferred after the bounded copy succeeds.
            unsafe { self.dealloc(pointer, layout) };
        }
        replacement
    }
}

#[test]
fn expected_payload_and_codec_scratch_wipe_on_success_and_signature_failure() {
    OBSERVING.store(true, Relaxed);
    drop(std::hint::black_box(IDENTIFYING_TEXT.to_owned()));
    OBSERVING.store(false, Relaxed);
    assert!(UNWIPED_RELEASES.load(Relaxed) > 0);
    UNWIPED_RELEASES.store(0, Relaxed);

    let mut seed = Zeroizing::new([0; 32]);
    *seed.last_mut().unwrap() = 2;
    let (public, private) =
        reallyme_crypto::dispatch::derive_keypair(Algorithm::P256, &*seed).unwrap();
    let public = Zeroizing::new(public);
    let key = cose_key_from_signature_public_bytes(CoseSignatureAlgorithm::Es256, &public).unwrap();
    let key = cose_key_to_vec(&key).unwrap();
    let transcript = [0x83, 0xf6, 0xf6, 0xf6];
    let payload = Zeroizing::new(
        build_device_authentication_cbor(&DeviceAuthenticationInput {
            session_transcript_cbor: &transcript,
            doc_type: IDENTIFYING_TEXT,
            device_name_spaces_cbor: &[0xa0],
        })
        .unwrap(),
    );
    let mut signature = cose_sign1_detached_with_signature_algorithm(
        CoseSignatureAlgorithm::Es256,
        &payload,
        &private,
        None,
    )
    .unwrap();
    *signature.last_mut().unwrap() ^= 1;

    OBSERVING.store(true, Relaxed);
    drop(Zeroizing::new(
        build_device_authentication_cbor(&DeviceAuthenticationInput {
            session_transcript_cbor: &transcript,
            doc_type: IDENTIFYING_TEXT,
            device_name_spaces_cbor: &[0xa0],
        })
        .unwrap(),
    ));
    let result = validate_device_auth(&DeviceAuthenticationValidationInput {
        device_auth: &signature,
        device_key_cose_key_cbor: &key,
        expected_session_transcript_cbor: &transcript,
        doc_type: IDENTIFYING_TEXT,
        device_name_spaces_cbor: &[0xa0],
    });
    OBSERVING.store(false, Relaxed);
    assert_eq!(
        (result).err().map(IdentityReason::from),
        Some(IdentityReason::from(
            MdocEnvelopeError::InvalidDeviceSignature
        ))
    );
    assert_eq!(UNWIPED_RELEASES.load(Relaxed), 0);

    // Exercise the actual generated decoder after an earlier sensitive field
    // has been populated, both on normal destruction and a later wire error.
    let input = MdocDeviceAuthenticationVerificationInput::default()
        .with_authentication(MdocDeviceAuthenticationEvidence::DeviceMacCbor(
            IDENTIFYING_TEXT.as_bytes().to_vec().into(),
        ))
        .with_expected_authentication_cbor(payload.to_vec());
    let mut encoded = Zeroizing::new(input.encode_to_vec());
    OBSERVING.store(true, Relaxed);
    drop(MdocDeviceAuthenticationVerificationInput::decode(&mut encoded.as_slice()).unwrap());
    OBSERVING.store(false, Relaxed);
    assert_eq!(UNWIPED_RELEASES.load(Relaxed), 0);
    // Field 2 (device key), length 2, but only one byte remains.
    encoded.extend_from_slice(&[0x12, 0x02, 0x01]);
    OBSERVING.store(true, Relaxed);
    let failed = MdocDeviceAuthenticationVerificationInput::decode(&mut encoded.as_slice());
    OBSERVING.store(false, Relaxed);
    assert!(failed.is_err());
    assert_eq!(UNWIPED_RELEASES.load(Relaxed), 0);
}
