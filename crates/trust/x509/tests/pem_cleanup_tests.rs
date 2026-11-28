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
const ARMOR_MARKER: &str = "cHJpdmF0ZS1jbGVhbnVwLXJlZ3Jlc3Npb24tODNiZDVm";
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
            if [MARKER.as_bytes(), ARMOR_MARKER.as_bytes()]
                .iter()
                .any(|marker| bytes.windows(marker.len()).any(|window| window == *marker))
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
fn decoded_pem_blocks_are_cleared_on_all_ssi_exit_paths() {
    use openssl::{
        asn1::Asn1Time,
        bn::BigNum,
        ec::{EcGroup, EcKey},
        hash::MessageDigest,
        nid::Nid,
        pkey::PKey,
        x509::{X509NameBuilder, X509},
    };
    use reallyme_trust_x509::{parse_cert_pem, parse_chain_pem, X509Error};
    assert!(releases(|| drop(std::hint::black_box(MARKER.to_owned()))) > 0);
    assert!(releases(|| drop(std::hint::black_box(ARMOR_MARKER.to_owned()))) > 0);
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, MARKER).unwrap();
    let name = name.build();
    let mut certificate = X509::builder().unwrap();
    certificate.set_version(2).unwrap();
    certificate
        .set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    certificate.set_subject_name(&name).unwrap();
    certificate.set_issuer_name(&name).unwrap();
    certificate.set_pubkey(&key).unwrap();
    certificate
        .set_not_before(&Asn1Time::from_unix(1_800_000_000).unwrap())
        .unwrap();
    certificate
        .set_not_after(&Asn1Time::from_unix(1_900_000_000).unwrap())
        .unwrap();
    certificate.sign(&key, MessageDigest::sha256()).unwrap();
    let certificate = certificate.build();
    let good = certificate.to_pem().unwrap();
    let bad = pem::encode(&pem::Pem::new("CERTIFICATE", MARKER.as_bytes())).into_bytes();
    let ignored = pem::encode(&pem::Pem::new("PRIVATE KEY", MARKER.as_bytes())).into_bytes();
    let mut result = None;
    for (input, expected) in [
        (&good, None),
        (&bad, Some(X509Error::InvalidDer)),
        (&ignored, Some(X509Error::UnsupportedPemLabel)),
    ] {
        assert_eq!(
            releases(|| {
                result = parse_cert_pem(input).err();
            }),
            0
        );
        assert_eq!(result, expected);
    }
    let failing = [
        good.as_slice(),
        bad.as_slice(),
        good.as_slice(),
        ignored.as_slice(),
    ]
    .concat();
    assert_eq!(
        releases(|| {
            result = parse_chain_pem(&failing).err();
        }),
        0
    );
    assert_eq!(
        (result).map(IdentityReason::from),
        Some(IdentityReason::from(X509Error::InvalidDer))
    );
    let accepted = [ignored.as_slice(), good.as_slice(), good.as_slice()].concat();
    assert_eq!(
        releases(|| {
            result = parse_chain_pem(&accepted).err();
        }),
        0
    );
    assert_eq!(result, None);

    // A malformed later block used to abandon the earlier decoded allocations
    // inside the parser, before SSI could install a wiping owner. Also force
    // Base64 to write identifying bytes before it encounters invalid input.
    let mut partial_der = MARKER.as_bytes().to_vec();
    partial_der.extend_from_slice(&[0; 512]);
    let mut body = reallyme_codec::base64::bytes_to_base64(&partial_der).into_bytes();
    let last = body.last_mut().unwrap();
    *last = b'%';
    let partial = [
        b"-----BEGIN CERTIFICATE-----\n".as_slice(),
        &body,
        b"\n-----END CERTIFICATE-----\n",
    ]
    .concat();
    for input in [
        partial.clone(),
        [good.as_slice(), ignored.as_slice(), &partial].concat(),
    ] {
        assert_eq!(releases(|| result = parse_chain_pem(&input).err()), 0);
        let error = result.unwrap();
        assert_eq!(
            IdentityReason::from(error),
            IdentityReason::from(X509Error::InvalidPem)
        );
        assert!(matches!(error, X509Error::Upstream(_)));
    }
    assert_eq!(releases(|| result = parse_cert_pem(&partial).err()), 0);
    assert!(matches!(result, Some(X509Error::Upstream(_))));

    let mismatched = [
        good.as_slice(),
        ignored.as_slice(),
        b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END PRIVATE KEY-----\n",
    ]
    .concat();
    assert_eq!(releases(|| result = parse_chain_pem(&mismatched).err()), 0);
    assert!(matches!(result, Some(X509Error::Upstream(_))));
    let too_many = good.repeat(reallyme_trust_x509::MAX_X509_CHAIN_CERTIFICATES + 1);
    assert_eq!(releases(|| result = parse_chain_pem(&too_many).err()), 0);
    assert_eq!(
        result,
        Some(X509Error::ResourceLimitExceeded(
            reallyme_trust_x509::X509ResourceLimit::CertificateChainTooLong
        ))
    );
}
