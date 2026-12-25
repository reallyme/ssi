// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Observe live initialized allocations before their allocator releases them.

#![cfg(not(target_arch = "wasm32"))]
#![allow(unsafe_code, clippy::unwrap_used)]

use reallyme_ssi_proto::generated::json::JsonValue;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
    OnceLock,
};

const MARKER: &str = "private-cleanup-regression-83bd5f";
static ENCODED_TOKEN: OnceLock<String> = OnceLock::new();
static ENCODED_DISCLOSURE: OnceLock<String> = OnceLock::new();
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
                || [ENCODED_TOKEN.get(), ENCODED_DISCLOSURE.get()]
                    .into_iter()
                    .flatten()
                    .any(|encoded| {
                        bytes
                            .windows(encoded.len())
                            .any(|window| window == encoded.as_bytes())
                    })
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
fn verification_keeps_wiping_owners_through_rejection_and_success() {
    use reallyme_crypto::core::Algorithm;
    use reallyme_crypto::dispatch::generate_keypair;
    use reallyme_crypto::jwk::{p256_public_key_to_jwk, Jwk, JwkOptions};
    use reallyme_jose::jwt::{encode_signed_jwt_with_header_options, JwtHeaderEncodeOptions};
    use reallyme_sd_jwt::{
        verify_sd_jwt, verify_sd_jwt_receipt, SdJwtEnvelopeError, SdJwtReceiptVerificationPolicy,
        SdJwtVerificationOptions,
    };

    assert!(releases(|| drop(std::hint::black_box(MARKER.to_owned()))) > 0);
    let (public, private) = generate_keypair(Algorithm::P256).unwrap();
    let jwk = Jwk::Ec(
        p256_public_key_to_jwk(
            &public,
            JwkOptions {
                alg: true,
                use_sig: true,
                use_enc: false,
                kid: None,
            },
        )
        .unwrap(),
    );
    let claims = serde_json::json!({"private_claim":MARKER,"iat":1_800_000_000_u64,
        "exp":1_800_000_600_u64,"vct":"urn:test:credential"});
    let jwt = encode_signed_jwt_with_header_options(
        &claims,
        &jwk,
        &private,
        &JwtHeaderEncodeOptions::new(Some("dc+sd-jwt".to_owned())),
    )
    .unwrap();
    ENCODED_TOKEN.set(jwt.clone()).unwrap();
    assert!(releases(|| drop(std::hint::black_box(jwt.clone()))) > 0);
    let compact = format!("{jwt}~");
    let options = SdJwtVerificationOptions::new(1_800_000_000);
    let mut result = None;
    assert_eq!(
        releases(|| {
            result = verify_sd_jwt(&compact, &jwk, &public, &options).err();
        }),
        0
    );
    assert_eq!(result, None);

    let mut missing_binding = options;
    missing_binding.require_key_binding = true;
    assert_eq!(
        releases(|| {
            result = verify_sd_jwt(&compact, &jwk, &public, &missing_binding).err();
        }),
        0
    );
    assert_eq!(
        ((result).map(IdentityReason::from)),
        Some(IdentityReason::from(
            SdJwtEnvelopeError::InvalidKeyBindingJwt
        ))
    );

    let mut expired = options;
    expired.now_unix = 1_800_001_000;
    assert_eq!(
        releases(|| {
            result = verify_sd_jwt(&compact, &jwk, &public, &expired).err();
        }),
        0
    );
    assert!(result.is_some());

    let receipt = SdJwtReceiptVerificationPolicy::new(
        "https://issuer.example",
        "urn:test:credential",
        &jwk,
        &public,
        1_800_000_000,
        600,
    );
    assert_eq!(
        releases(|| {
            result = verify_sd_jwt_receipt(&compact, &jwk, &public, &receipt).err();
        }),
        0
    );
    assert_eq!(
        ((result).map(IdentityReason::from)),
        Some(IdentityReason::from(
            SdJwtEnvelopeError::MissingReceiptHolderBinding
        ))
    );

    // A property disclosure placed in an array fails only after the earlier
    // clear claim has already been copied into the reconstructed output.
    use reallyme_sd_jwt::{
        create_array_element_disclosure, create_object_property_disclosure, digest_disclosure,
        issue_sd_jwt, process_sd_jwt_payload, SdJwtDisclosureStrategy, SdJwtHashAlgorithm,
        SdJwtIssuanceInput, SdJwtIssuancePolicy, SdJwtIssuerType, SdJwtProcessingPolicy,
        SdJwtSaltSource,
    };
    const SALT: &str = "AAAAAAAAAAAAAAAAAAAAAA";
    let disclosure = create_object_property_disclosure(
        SALT,
        "claim",
        serde_json::from_value::<JsonValue>(serde_json::json!(MARKER)).unwrap(),
    )
    .unwrap();
    let encoded = disclosure.encoded().to_owned();
    ENCODED_DISCLOSURE.set(encoded.clone()).unwrap();
    let digest = digest_disclosure(&encoded, SdJwtHashAlgorithm::Sha256).unwrap();
    let payload = serde_json::json!({"a": MARKER, "z":[{"...":digest}]});
    assert_eq!(
        releases(|| {
            result = process_sd_jwt_payload(
                serde_json::from_value::<JsonValue>(payload.clone()).unwrap(),
                std::slice::from_ref(&encoded),
                SdJwtProcessingPolicy::default(),
            )
            .err();
        }),
        0
    );
    assert_eq!(
        ((result).map(IdentityReason::from)),
        Some(IdentityReason::from(
            SdJwtEnvelopeError::InvalidDisclosureFormat
        ))
    );

    let disclosure = create_object_property_disclosure(
        SALT,
        MARKER,
        serde_json::from_value::<JsonValue>(serde_json::json!(MARKER)).unwrap(),
    )
    .unwrap();
    let digest = digest_disclosure(disclosure.encoded(), SdJwtHashAlgorithm::Sha256).unwrap();
    let claims = serde_json::json!({MARKER: {"_sd": [digest]}, "exp": 1_800_000_600_u64,
        "vct": "urn:test:credential"});
    let jwt = encode_signed_jwt_with_header_options(
        &claims,
        &jwk,
        &private,
        &JwtHeaderEncodeOptions::new(Some("dc+sd-jwt".to_owned())),
    )
    .unwrap();
    let compact =
        reallyme_sd_jwt::serialize_sd_jwt_compact(&jwt, &[disclosure.encoded().to_owned()])
            .unwrap();
    // The retained path itself contains identifying names. They must be wiped
    // both when temporal validation rejects after reconstruction and on drop.
    assert_eq!(
        releases(|| {
            assert!(verify_sd_jwt(&compact, &jwk, &public, &expired).is_err());
            let verified = verify_sd_jwt(&compact, &jwk, &public, &options).unwrap();
            let claim = verified.authenticated_disclosures().next().unwrap();
            use reallyme_sd_jwt::SdJwtDisclosurePathComponent::Name;
            assert!(claim.path().eq([Name(MARKER), Name(MARKER)]));
            assert_eq!(claim.value().as_str(), Some(MARKER));
        }),
        0
    );

    // Ownership begins before validating a salt or claim name, and temporary
    // disclosure JSON stays protected even when it exceeds a serializer chunk.
    for (salt, name) in [("!", "claim"), (SALT, "_sd"), (SALT, "claim")] {
        let value = serde_json::json!([MARKER, MARKER.repeat(64)]);
        assert_eq!(
            releases(|| {
                result = create_object_property_disclosure(
                    salt,
                    name,
                    serde_json::from_value::<JsonValue>(value.clone()).unwrap(),
                )
                .err();
            }),
            0
        );
        assert_eq!(result.is_none(), salt == SALT && name == "claim");
    }
    for salt in ["!", SALT] {
        let value = serde_json::json!([MARKER, MARKER.repeat(64)]);
        assert_eq!(
            releases(|| {
                result = create_array_element_disclosure(
                    salt,
                    serde_json::from_value::<JsonValue>(value.clone()).unwrap(),
                )
                .err();
            }),
            0
        );
        assert_eq!(result.is_none(), salt == SALT);
    }

    // Exercise rejection after one transformed claim and a generated salt.
    struct FailSecondSalt(usize);
    impl SdJwtSaltSource for FailSecondSalt {
        fn next_salt(&mut self) -> Result<String, SdJwtEnvelopeError> {
            self.0 += 1;
            if self.0 == 1 {
                Ok(SALT.to_owned())
            } else {
                Err(SdJwtEnvelopeError::Crypto)
            }
        }
        fn next_decoy_digest(&mut self) -> Result<String, SdJwtEnvelopeError> {
            Err(SdJwtEnvelopeError::Crypto)
        }
    }
    let input = SdJwtIssuanceInput {
        claims: serde_json::from_value::<JsonValue>(serde_json::json!({"a":MARKER,"b":MARKER}))
            .unwrap(),
        issuer_jwk: &jwk,
        issuer_private_key: &private,
        policy: SdJwtIssuancePolicy {
            issuer_type: SdJwtIssuerType::Jwt,
            disclosure_strategy: SdJwtDisclosureStrategy::AllLevels,
            ..SdJwtIssuancePolicy::default()
        },
    };
    assert_eq!(
        releases(|| {
            result = issue_sd_jwt(input, &mut FailSecondSalt(0)).err();
        }),
        0
    );
    assert_eq!(
        ((result).map(IdentityReason::from)),
        Some(IdentityReason::from(SdJwtEnvelopeError::Crypto))
    );
    // Compact composition must neither leak its partial result on rejection
    // nor reallocate a populated credential when appending holder binding.
    use reallyme_sd_jwt::{parse_sd_jwt_compact, serialize_sd_jwt_kb_compact};
    use zeroize::Zeroizing;
    for binding in ["invalid", jwt.as_str()] {
        assert_eq!(
            releases(|| {
                result = serialize_sd_jwt_kb_compact(&jwt, &[], binding)
                    .map(Zeroizing::new)
                    .err();
            }),
            0
        );
        assert_eq!(result.is_none(), binding == jwt);
    }
    let malformed = format!("{jwt}~{encoded}~~");
    assert_eq!(
        releases(|| {
            result = parse_sd_jwt_compact(&malformed).err();
        }),
        0
    );
    assert_eq!(
        ((result).map(IdentityReason::from)),
        Some(IdentityReason::from(
            SdJwtEnvelopeError::InvalidDisclosureEncoding
        ))
    );
}
