// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Observe live initialized allocations before their allocator releases them.

#![cfg(not(target_arch = "wasm32"))]
#![allow(unsafe_code, clippy::unwrap_used)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};

const MARKER: &str = "private-cleanup-regression-83bd5f";
const KEY_MARKER: &str = "private-key-cleanup-83bd5f";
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
                || bytes
                    .windows(KEY_MARKER.len())
                    .any(|window| window == KEY_MARKER.as_bytes())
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

fn require_wipe_owner<T: zeroize::ZeroizeOnDrop>() {}

#[test]
fn did_json_and_key_temporaries_wipe_on_success_and_validation_failure() {
    use reallyme_codec::base64url::bytes_to_base64url;
    use reallyme_did_method_ebsi::{
        parse_and_validate_did_ebsi_document, DidEbsiDocument, DidEbsiDocumentLimits,
        DidEbsiErrorReason,
    };
    use reallyme_did_method_jwk::{
        generate_did_jwk, generate_did_jwk_from_json_bytes, parse_did_jwk, DidJwkErrorReason,
        DidJwkIdentifier,
    };
    use reallyme_did_method_web::{
        parse_and_validate_did_web_document, parse_did_web, DidWebDocument, DidWebDocumentLimits,
        DidWebErrorReason,
    };
    require_wipe_owner::<DidJwkIdentifier>();
    require_wipe_owner::<DidWebDocument>();
    require_wipe_owner::<DidEbsiDocument>();
    assert!(releases(|| drop(std::hint::black_box(MARKER.to_owned()))) > 0);
    assert!(releases(|| drop(std::hint::black_box(KEY_MARKER.to_owned()))) > 0);

    let mut key = KEY_MARKER.as_bytes().to_vec();
    key.resize(32, b'.');
    let x = bytes_to_base64url(&key);
    let jwk = format!(
        r#"{{"kty":"OKP","crv":"X25519","x":"{x}","kid":"{MARKER}","extension":{{"{MARKER}":["{MARKER}",1.0,18446744073709551615]}}}}"#
    );
    let did = format!("did:jwk:{}", bytes_to_base64url(jwk.as_bytes()));
    assert_eq!(
        releases(|| {
            let parsed = parse_did_jwk(&did).unwrap();
            assert!(!format!("{parsed:?}").contains(MARKER));
            assert_eq!(parsed.jwk.get("kid").and_then(|v| v.as_str()), Some(MARKER));
            drop(parsed.clone());
            drop(parsed);
        }),
        0
    );
    let value: serde_json::Value = serde_json::from_str(&jwk).unwrap();
    let expected = format!(
        "did:jwk:{}",
        bytes_to_base64url(&serde_json::to_vec(&value).unwrap())
    );
    let value =
        serde_json::from_value::<reallyme_ssi_proto::generated::json::JsonValue>(value.clone())
            .unwrap();
    assert_eq!(
        releases(|| assert_eq!(generate_did_jwk(&value).unwrap(), expected)),
        0
    );
    assert_eq!(
        releases(|| assert_eq!(
            generate_did_jwk_from_json_bytes(jwk.as_bytes()).unwrap(),
            did
        )),
        0
    );
    for (json, reason) in [
        (
            format!(
                r#"{{"kty":"OKP","crv":"X25519","x":"{x}","d":"{MARKER}","{MARKER}":"{MARKER}"}}"#
            ),
            DidJwkErrorReason::PrivateKeyMaterial,
        ),
        (
            format!(r#"{{"kty":"EC","crv":"unsupported","x":"{x}","y":"{x}","kid":"{MARKER}"}}"#),
            DidJwkErrorReason::InvalidPublicJwk,
        ),
        (
            format!(
                r#"{{"kty":"OKP","crv":"X25519","x":"{x}","kid":"{MARKER}","kid":"duplicate"}}"#
            ),
            DidJwkErrorReason::InvalidJson,
        ),
        (
            format!(r#"{{"kid":"{MARKER}","malformed":}}"#),
            DidJwkErrorReason::InvalidJson,
        ),
    ] {
        let did = format!("did:jwk:{}", bytes_to_base64url(json.as_bytes()));
        assert_eq!(
            releases(|| {
                assert_eq!(parse_did_jwk(&did).err().unwrap().reason, reason);
                assert_eq!(
                    generate_did_jwk_from_json_bytes(json.as_bytes())
                        .err()
                        .unwrap()
                        .reason,
                    reason
                );
            }),
            0
        );
    }

    let requested = parse_did_web("did:web:example.com").unwrap();
    let web =
        format!(r#"{{"id":"did:web:example.com","{MARKER}":{{"{MARKER}":["{MARKER}",42]}}}}"#);
    assert_eq!(
        releases(|| {
            let parsed = parse_and_validate_did_web_document(
                &requested,
                web.as_bytes(),
                DidWebDocumentLimits::default(),
            )
            .unwrap();
            assert_eq!(parsed.as_bytes(), web.as_bytes());
            assert!(!format!("{parsed:?}").contains(MARKER));
            drop(parsed);
        }),
        0
    );
    assert_eq!(
        releases(|| {
            let limits = DidWebDocumentLimits {
                max_nodes: 1,
                ..DidWebDocumentLimits::default()
            };
            assert_eq!(
                parse_and_validate_did_web_document(&requested, web.as_bytes(), limits)
                    .err()
                    .unwrap()
                    .reason,
                DidWebErrorReason::JsonDepthExceeded
            );
        }),
        0
    );
    let invalid_web = web.replace("did:web:example.com", "did:web:wrong.example");
    assert_eq!(
        releases(|| {
            assert_eq!(
                parse_and_validate_did_web_document(
                    &requested,
                    invalid_web.as_bytes(),
                    DidWebDocumentLimits::default()
                )
                .err()
                .unwrap()
                .reason,
                DidWebErrorReason::DocumentIdentifierMismatch
            );
        }),
        0
    );

    struct RejectJsonLd;
    impl reallyme_did_method_web::DidWebJsonLdProcessor for RejectJsonLd {
        fn validate_json_ld(
            &self,
            bytes: &[u8],
        ) -> Result<(), reallyme_did_method_web::DidWebJsonLdError> {
            assert!(bytes
                .windows(MARKER.len())
                .any(|window| window == MARKER.as_bytes()));
            Err(reallyme_did_method_web::DidWebJsonLdError::new(
                reallyme_did_method_web::DidWebJsonLdErrorReason::InvalidDocument,
            ))
        }
    }
    let with_context = format!(
        r#"{{"@context":"https://www.w3.org/ns/did/v1","id":"did:web:example.com","{MARKER}":"{MARKER}"}}"#
    );
    assert_eq!(
        releases(|| {
            assert_eq!(
                parse_and_validate_did_web_document(
                    &requested,
                    with_context.as_bytes(),
                    DidWebDocumentLimits::default()
                )
                .err()
                .unwrap()
                .reason,
                DidWebErrorReason::JsonLdProcessorUnavailable
            );
        }),
        0
    );
    assert_eq!(
        releases(|| {
            let error = reallyme_did_method_web::parse_and_validate_did_web_document_with_json_ld_processor(
            &requested, with_context.as_bytes(), DidWebDocumentLimits::default(), &RejectJsonLd,
        ).err().unwrap();
            assert_eq!(error.reason, DidWebErrorReason::InvalidJsonLd);
        }),
        0
    );

    const EBSI: &str = "did:ebsi:zub5ZZUfHLLptCduwEy8xRj";
    let ebsi = format!(
        r#"{{"@context":"https://www.w3.org/ns/did/v1","id":"{EBSI}","controller":["{EBSI}"],"verificationMethod":[{{"id":"{EBSI}#key","type":"JsonWebKey2020","controller":"{EBSI}","publicKeyJwk":{{"kty":"EC","crv":"P-256","x":"axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY","y":"T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"}}}}],"capabilityInvocation":["{EBSI}#key"],"{MARKER}":{{"{MARKER}":"{MARKER}"}}}}"#
    );
    assert_eq!(
        releases(|| {
            let parsed = parse_and_validate_did_ebsi_document(
                EBSI,
                ebsi.as_bytes(),
                DidEbsiDocumentLimits::default(),
            )
            .unwrap();
            assert_eq!(parsed.as_bytes(), ebsi.as_bytes());
            assert!(!format!("{parsed:?}").contains(MARKER));
            drop(parsed);
        }),
        0
    );
    assert_eq!(
        releases(|| {
            let limits = DidEbsiDocumentLimits {
                max_nodes: 1,
                ..DidEbsiDocumentLimits::default()
            };
            assert_eq!(
                parse_and_validate_did_ebsi_document(EBSI, ebsi.as_bytes(), limits)
                    .err()
                    .unwrap()
                    .reason,
                DidEbsiErrorReason::DocumentLimitExceeded
            );
        }),
        0
    );
    let invalid_ebsi = ebsi.replace(&format!(r#""controller":["{EBSI}"]"#), r#""controller":[]"#);
    assert_eq!(
        releases(|| assert!(parse_and_validate_did_ebsi_document(
            EBSI,
            invalid_ebsi.as_bytes(),
            DidEbsiDocumentLimits::default()
        )
        .is_err())),
        0
    );

    let state = format!(r#"{{"{MARKER}":"{MARKER}"}}"#);
    let encoded = bytes_to_base64url(state.as_bytes());
    assert_eq!(
        releases(|| {
            assert!(reallyme_did_method_ion::generate_long_form_did_ion(
                reallyme_did_method_ion::IonNetwork::Mainnet,
                "EiCxAP7PtUg7HKSX0H3Refli8XIyD-_PI9y-iuxhh8sx9g",
                &encoded,
            )
            .is_err());
        }),
        0
    );
}
