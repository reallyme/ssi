// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verification of signed ETSI timestamp token declarations.

#![allow(clippy::expect_used)]

use identity_trust_openssl::timestamp::{verify_timestamp_response, TimestampResponseReason};
use reallyme_ssi_proto::generated::proto::identity::trust::timestamp::v1::{
    TimestampResponseProfile, VerifyTimestampResponse,
};

const REQUEST: &[u8] = include_bytes!("fixtures/etsi-timestamp/request.der");
const ROOT: &[u8] = include_bytes!("fixtures/etsi-timestamp/root.der");
const SIGNER: &[u8] = include_bytes!("fixtures/etsi-timestamp/signer.der");
const PRECISE: &[u8] = include_bytes!("fixtures/etsi-timestamp/precise.der");
const DUPLICATE: &[u8] = include_bytes!("fixtures/etsi-timestamp/duplicate-marker.der");
const CRITICAL: &[u8] = include_bytes!("fixtures/etsi-timestamp/critical.der");
const INACCURATE: &[u8] = include_bytes!("fixtures/etsi-timestamp/inaccurate.der");
const FIXTURE_TIME: i64 = 1_796_746_398;

fn verify_request(reply: &[u8], profile: TimestampResponseProfile) -> VerifyTimestampResponse {
    VerifyTimestampResponse::default()
        .with_request_der(REQUEST.to_vec())
        .with_response_der(reply.to_vec())
        .with_trust_anchor_der(vec![ROOT.to_vec().into()])
        .with_not_before_unix_seconds(FIXTURE_TIME)
        .with_not_after_unix_seconds(FIXTURE_TIME)
        .with_profile(profile)
}

#[test]
fn verifies_the_authenticated_etsi_declaration_and_signed_accuracy() {
    let result = verify_timestamp_response(&verify_request(
        PRECISE,
        TimestampResponseProfile::EtsiQualifiedToken,
    ))
    .expect("independently signed ETSI timestamp token");
    assert_eq!(result.signer_certificate_der.as_slice(), SIGNER);
    assert_eq!(result.generated_at_unix_seconds, FIXTURE_TIME);
    assert_eq!(result.generated_at_nanos, 125_000_000);
    assert_eq!(result.declared_accuracy_micros, Some(125_000));
}

#[test]
fn rejects_each_signed_profile_violation_after_cryptographic_verification() {
    for response in [DUPLICATE, CRITICAL, INACCURATE] {
        let baseline =
            verify_timestamp_response(&verify_request(response, TimestampResponseProfile::Rfc3161))
                .expect("invalid ETSI profile on a valid RFC 3161 token");
        assert_eq!(baseline.signer_certificate_der.as_slice(), SIGNER);
        assert_eq!(baseline.declared_accuracy_micros, None);

        let failure = verify_timestamp_response(&verify_request(
            response,
            TimestampResponseProfile::EtsiQualifiedToken,
        ))
        .expect_err("the token violates an ETSI requirement");
        assert_eq!(
            failure.reason,
            TimestampResponseReason::InvalidQualifiedProfile
        );
    }
}

#[test]
fn rejects_unrecognized_verification_profile() {
    let mut request = verify_request(PRECISE, TimestampResponseProfile::Unspecified);
    request.profile = 71.into();
    assert_eq!(
        verify_timestamp_response(&request)
            .expect_err("the verification profile is unknown")
            .reason,
        TimestampResponseReason::UnsupportedProfile
    );
}
