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
fn issuance_processing_and_verification_clear_identifying_temporaries() {
    use codec_base64url::bytes_to_base64url;
    use crypto_core::Algorithm;
    use crypto_dispatch::generate_keypair;
    use envelopes_jwk::{Jwk, OkpJwk};
    use envelopes_jwt::jwt::{encode_signed_jwt_with_header_options, JwtHeaderEncodeOptions};
    use identity_vc_ietf_sd_jwt::{
        issue_ietf_sd_jwt_vc, issue_ietf_sd_jwt_vc_with_signer, issue_rfc9901_sd_jwt,
        verify_ietf_sd_jwt_vc, verify_rfc9901_sd_jwt, IetfSdJwtIssueInput, IetfSdJwtTemporalPolicy,
        IetfSdJwtVcError, Rfc9901IssueInput, SdJwtArtifact, SelectiveDisclosureStrategy,
    };
    use serde_json::json;
    assert!(releases(|| drop(std::hint::black_box(MARKER.to_owned()))) > 0);
    let (public, private) = generate_keypair(Algorithm::Ed25519).unwrap();
    let jwk = Jwk::Okp(OkpJwk {
        kty: "OKP".into(),
        crv: "Ed25519".into(),
        x: bytes_to_base64url(&public),
        alg: Some("EdDSA".into()),
        kid: None,
        use_: None,
    });
    let policy = IetfSdJwtTemporalPolicy::new(1_738_100_100);
    let mut input = IetfSdJwtIssueInput::new("https://issuer.example");
    use reallyme_ssi_proto::generated::json::{JsonMember, JsonValue};
    input.public_claims.members.push(
        JsonMember::default()
            .with_name("public")
            .with_value(serde_json::from_value::<JsonValue>(json!(MARKER.repeat(64))).unwrap()),
    );
    input.selective_claims.members.push(
        JsonMember::default()
            .with_name("private")
            .with_value(serde_json::from_value::<JsonValue>(json!({(MARKER): MARKER})).unwrap()),
    );
    assert_eq!(
        releases(|| drop(issue_ietf_sd_jwt_vc(&input, &jwk, &private).unwrap())),
        0
    );
    assert_eq!(
        releases(|| assert!(issue_ietf_sd_jwt_vc(&input, &jwk, &[]).is_err())),
        0
    );
    struct InvalidKeySigner;
    impl crypto_signer::Signer for InvalidKeySigner {
        fn alg(&self) -> Algorithm {
            Algorithm::Ed25519
        }
        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, crypto_signer::CryptoError> {
            crypto_dispatch::sign(Algorithm::Ed25519, &[], message)
        }
    }
    assert_eq!(
        releases(|| assert!(
            issue_ietf_sd_jwt_vc_with_signer(&input, &jwk, &InvalidKeySigner).is_err()
        )),
        0
    );
    let issued = issue_ietf_sd_jwt_vc(&input, &jwk, &private).unwrap();
    let compact = issued.to_compact().unwrap();
    assert_eq!(
        releases(|| drop(verify_ietf_sd_jwt_vc(&compact, &jwk, &public, &policy).unwrap())),
        0
    );

    let claims = json!({"a": MARKER, "nested": [MARKER, {"inner": MARKER}]});
    let recursive = Rfc9901IssueInput::new(
        "https://issuer.example",
        serde_json::from_value::<reallyme_ssi_proto::generated::json::JsonValue>(claims.clone())
            .unwrap(),
    );
    assert_eq!(
        releases(|| drop(issue_rfc9901_sd_jwt(&recursive, &jwk, &private).unwrap())),
        0
    );
    assert_eq!(
        releases(|| assert!(issue_rfc9901_sd_jwt(&recursive, &jwk, &[]).is_err())),
        0
    );
    let artifact = issue_rfc9901_sd_jwt(&recursive, &jwk, &private).unwrap();
    assert_eq!(
        releases(|| drop(verify_rfc9901_sd_jwt(&artifact, &jwk, &public, &policy, None).unwrap())),
        0
    );
    for claims in [
        json!({"a": MARKER, "z": {"_sd": []}}),
        json!({"a": [MARKER, {"_sd": []}]}),
        json!({"a": MARKER}),
    ] {
        let mut input = Rfc9901IssueInput::new(
            "https://issuer.example",
            serde_json::from_value::<reallyme_ssi_proto::generated::json::JsonValue>(
                claims.clone(),
            )
            .unwrap(),
        );
        input.strategy = SelectiveDisclosureStrategy::JsonPaths;
        input.custom_json_paths = vec![format!("$.missing-{MARKER}")];
        assert_eq!(
            releases(|| assert!(issue_rfc9901_sd_jwt(&input, &jwk, &private).is_err())),
            0
        );
    }

    // Both decoders authenticate these malformed disclosures before rejecting
    // their framing. Earlier identifying subtrees must survive no failure path.
    for disclosure in [
        json!([[], "name", MARKER]),
        json!(["salt", false, {(MARKER): MARKER}]),
        json!([false, MARKER]),
        json!(["salt", "name", MARKER, "extra"]),
    ] {
        let encoded = bytes_to_base64url(&serde_json::to_vec(&disclosure).unwrap());
        let digest = bytes_to_base64url(crypto_sha2_256::digest(encoded.as_bytes()).as_bytes());
        let payload = json!({"iss":"https://issuer.example", "private": MARKER, "_sd":[digest], "_sd_alg":"sha-256"});
        let jwt = encode_signed_jwt_with_header_options(
            &payload,
            &jwk,
            &private,
            &JwtHeaderEncodeOptions::new(Some("dc+sd-jwt".into())),
        )
        .unwrap();
        let artifact = SdJwtArtifact {
            issuer_signed_jwt: jwt,
            disclosures: vec![encoded],
            kb_jwt: None,
            records: Vec::new(),
        };
        let compact = artifact.to_compact().unwrap();
        assert_eq!(
            releases(|| {
                assert!(
                    ((verify_rfc9901_sd_jwt(&artifact, &jwk, &public, &policy, None))
                        .err()
                        .map(IdentityReason::from)
                        == Some(IdentityReason::from(IetfSdJwtVcError::InvalidDisclosure)))
                );
                assert!(
                    ((verify_ietf_sd_jwt_vc(&compact, &jwk, &public, &policy))
                        .err()
                        .map(IdentityReason::from)
                        == Some(IdentityReason::from(IetfSdJwtVcError::InvalidDisclosure)))
                );
            }),
            0
        );
    }
    let payload = json!({"iss":"https://issuer.example", "private": MARKER, "exp":1});
    let jwt = encode_signed_jwt_with_header_options(
        &payload,
        &jwk,
        &private,
        &JwtHeaderEncodeOptions::new(Some("dc+sd-jwt".into())),
    )
    .unwrap();
    let artifact = SdJwtArtifact {
        issuer_signed_jwt: jwt,
        disclosures: Vec::new(),
        kb_jwt: None,
        records: Vec::new(),
    };
    let compact = artifact.to_compact().unwrap();
    assert_eq!(
        releases(|| {
            assert!(verify_rfc9901_sd_jwt(&artifact, &jwk, &public, &policy, None).is_err());
            assert!(verify_ietf_sd_jwt_vc(&compact, &jwk, &public, &policy).is_err());
        }),
        0
    );
    // Malformed compact input is rejected before any owned substring exists.
    let invalid = format!("issuer.{MARKER}.signature~{MARKER}~~");
    assert_eq!(
        releases(|| assert!(SdJwtArtifact::from_compact(&invalid).is_err())),
        0
    );
    let invalid_jwk = Jwk::Okp(OkpJwk {
        kty: "OKP".into(),
        crv: "Ed25519".into(),
        x: bytes_to_base64url(&public),
        alg: None,
        kid: None,
        use_: None,
    });
    assert_eq!(
        releases(|| assert!(
            verify_ietf_sd_jwt_vc(&invalid, &invalid_jwk, &public, &policy).is_err()
        )),
        0
    );
}
