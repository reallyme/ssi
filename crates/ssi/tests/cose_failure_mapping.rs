// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared COSE MAC failures retain their authoritative protobuf stack code.

use buffa::{Enumeration, Message};
use reallyme_cose::CoseMac0ErrorReason as Mac0;
use reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use reallyme_ssi_proto::upstream_failure::UpstreamFailure;
use serde::Deserialize;

#[derive(Deserialize)]
struct Vectors {
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    id: String,
    domain: String,
    reason_enum: String,
    reason: String,
    reason_code: u32,
    wire_hex: String,
}

#[test]
#[allow(clippy::expect_used)]
fn cose_mac0_failures_match_language_neutral_wire_vectors() {
    let vectors: Vectors =
        serde_json::from_str(include_str!("../../../vectors/failure-mapping.json"))
            .expect("valid language-neutral failure vectors");
    let failures = [
        ("authentication_failed", Mac0::AuthenticationFailed),
        ("detached_payload_required", Mac0::DetachedPayloadRequired),
    ];
    assert_eq!(
        vectors
            .cases
            .iter()
            .filter(|case| case.id.starts_with("cose_mac0."))
            .count(),
        failures.len()
    );
    for (label, failure) in failures {
        let expected = vectors
            .cases
            .iter()
            .find(|case| case.id.strip_prefix("cose_mac0.") == Some(label))
            .expect("every native failure has an independent wire vector");
        let failure: reallyme_cose::CoseMac0Error = failure.into();
        let reason = failure.reason();
        assert_eq!(reason.proto_name(), expected.reason);
        assert_eq!(expected.reason_enum, "reallyme.cose.v1.CoseErrorReason");
        let stack: IdentityStackError = UpstreamFailure::cose(
            reason,
            IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_INVALID_INPUT,
        )
        .into();
        assert_eq!(
            stack.domain.as_known().expect("known owner").proto_name(),
            expected.domain
        );
        assert_eq!(stack.reason_code, expected.reason_code);
        let encoded = stack
            .try_encode_to_vec()
            .expect("encode fixed stack envelope");
        let hex: String = encoded.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(hex, expected.wire_hex);
    }
}
