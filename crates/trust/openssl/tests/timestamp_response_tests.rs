// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Independent OpenSSL RFC 3161 response fixtures.

#![cfg(not(target_arch = "wasm32"))]
#![allow(clippy::unwrap_used)]

use identity_trust_openssl::timestamp::{
    verify_timestamp_response, TimestampResponseReason as Reason,
};
use reallyme_ssi_proto::generated::proto::identity::trust::timestamp::v1::VerifyTimestampResponse;

const QUERY: &[u8] = include_bytes!("fixtures/rfc3161/request.der");
const REPLY: &[u8] = include_bytes!("fixtures/rfc3161/response.der");
const ROOT: &[u8] = include_bytes!("fixtures/rfc3161/root.der");
const SIGNER: &[u8] = include_bytes!("fixtures/rfc3161/signer.der");
const FIXTURE_TIME: i64 = 1_796_744_654;
const FIXTURE_NANOSECONDS: u32 = 279_767_000;

fn request() -> VerifyTimestampResponse {
    VerifyTimestampResponse::default()
        .with_request_der(QUERY.to_vec())
        .with_response_der(REPLY.to_vec())
        .with_trust_anchor_der(vec![ROOT.to_vec().into()])
        .with_not_before_unix_seconds(FIXTURE_TIME)
        .with_not_after_unix_seconds(FIXTURE_TIME)
}

#[test]
fn authenticates_the_exact_signer_and_signed_fractional_generation_time() {
    let result = verify_timestamp_response(&request()).unwrap();
    assert_eq!(result.signer_certificate_der.as_slice(), SIGNER);
    assert_eq!(result.generated_at_unix_seconds, FIXTURE_TIME);
    assert_eq!(result.generated_at_nanos, FIXTURE_NANOSECONDS);
}

#[test]
fn rejects_independent_imprint_policy_and_nonce_substitution() {
    for source in [
        [0x11; 32].as_slice(),
        &[0x2a, 3, 4, 17],
        &[0x32, 0xb2, 0x99, 0x09, 0x63, 0xec, 0xe0, 0x6a],
    ] {
        let mut query = QUERY.to_vec();
        let offset = query
            .windows(source.len())
            .position(|window| window == source)
            .unwrap();
        let byte = query
            .get_mut(
                offset
                    .checked_add(source.len())
                    .unwrap()
                    .checked_sub(1)
                    .unwrap(),
            )
            .unwrap();
        *byte ^= 1;
        assert_eq!(
            verify_timestamp_response(&request().with_request_der(query))
                .unwrap_err()
                .reason,
            Reason::VerificationFailed
        );
    }
}

#[test]
fn rejects_untrusted_or_non_ca_anchors_and_out_of_window_replies() {
    let untrusted = X509_TEST_ROOT;
    assert_eq!(
        verify_timestamp_response(
            &request().with_trust_anchor_der(vec![untrusted.to_vec().into()])
        )
        .unwrap_err()
        .reason,
        Reason::VerificationFailed
    );
    assert_eq!(
        verify_timestamp_response(&request().with_trust_anchor_der(vec![SIGNER.to_vec().into()]))
            .unwrap_err()
            .reason,
        Reason::InvalidTrustAnchor
    );
    assert_eq!(
        verify_timestamp_response(
            &request()
                .with_not_before_unix_seconds(FIXTURE_TIME.checked_add(1).unwrap())
                .with_not_after_unix_seconds(FIXTURE_TIME.checked_add(60).unwrap())
        )
        .unwrap_err()
        .reason,
        Reason::InvalidGenerationTime
    );
}

#[test]
fn rejects_tampered_signed_time_and_malformed_framing() {
    let mut tampered = REPLY.to_vec();
    let original = b"20261208154414.279767Z";
    let time_offset = tampered
        .windows(original.len())
        .position(|window| window == original)
        .unwrap();
    let fraction = time_offset.checked_add(15).unwrap();
    *tampered.get_mut(fraction).unwrap() = b'3';
    assert_eq!(
        verify_timestamp_response(&request().with_response_der(tampered))
            .unwrap_err()
            .reason,
        Reason::VerificationFailed
    );
    let mut extra_response = REPLY.to_vec();
    extra_response.push(0);
    assert_eq!(
        verify_timestamp_response(&request().with_response_der(extra_response))
            .unwrap_err()
            .reason,
        Reason::InvalidResponse
    );
    let mut extra_query = QUERY.to_vec();
    extra_query.push(0);
    assert_eq!(
        verify_timestamp_response(&request().with_request_der(extra_query))
            .unwrap_err()
            .reason,
        Reason::InvalidRequest
    );
}

const X509_TEST_ROOT: &[u8] = include_bytes!("fixtures/rfc3161/unrelated-root.der");
