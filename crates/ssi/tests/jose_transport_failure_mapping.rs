// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared JOSE transport failures retain their unambiguous protobuf stack code.

use buffa::{Enumeration, Message};
use reallyme_jose::jws::transport::JwsTransportErrorReason as Transport;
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
fn jose_transport_failures_match_language_neutral_wire_vectors() {
    let vectors: Vectors =
        serde_json::from_str(include_str!("../../../vectors/failure-mapping.json"))
            .expect("valid language-neutral failure vectors");
    let failures = [
        ("missing_policy", Transport::MissingPolicy),
        (
            "invalid_character_policy",
            Transport::InvalidCharacterPolicy,
        ),
        ("missing_budget", Transport::MissingBudget),
        ("missing_member", Transport::MissingMember),
        ("input_too_large", Transport::InputTooLarge),
        ("output_too_large", Transport::OutputTooLarge),
        ("invalid_framing", Transport::InvalidFraming),
        ("empty_member", Transport::EmptyMember),
        ("invalid_characters", Transport::InvalidCharacters),
        ("length_overflow", Transport::LengthOverflow),
        ("allocation", Transport::Allocation),
    ];
    assert_eq!(
        vectors
            .cases
            .iter()
            .filter(|case| case.id.starts_with("jose_transport."))
            .count(),
        failures.len()
    );
    for (label, failure) in failures {
        let expected = vectors
            .cases
            .iter()
            .find(|case| case.id.strip_prefix("jose_transport.") == Some(label))
            .expect("every native failure has an independent wire vector");
        let reason = failure.stack_reason();
        assert_eq!(reason.proto_name(), expected.reason);
        assert_eq!(expected.reason_enum, "reallyme.jose.v1.JoseErrorReason");
        let stack: IdentityStackError = UpstreamFailure::jose(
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
