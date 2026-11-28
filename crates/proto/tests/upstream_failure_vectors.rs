// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Stable component ownership across protocol reinterpretation and wire transport.

#![cfg(feature = "generated")]

use buffa::{Enumeration, Message};
use reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use reallyme_ssi_proto::upstream_failure::{
    CodecErrorReason, CoseErrorReason, CryptoErrorReason, JoseErrorReason, UpstreamFailure,
};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    id: String,
    domain: String,
    reason_enum: String,
    reason: String,
    reason_code: u32,
    wire_hex: String,
}

#[test]
#[allow(clippy::expect_used, clippy::panic)]
fn upstream_reason_codes_survive_context_changes() {
    let vectors: Vectors =
        serde_json::from_str(include_str!("../../../vectors/failure-mapping.json"))
            .expect("valid failure vectors");
    let context = IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_INVALID_INPUT;
    let changed_context = IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_INVALID_SIGNATURE;
    let mut checked = 0;
    for case in vectors
        .cases
        .iter()
        .filter(|case| case.id.starts_with("upstream."))
    {
        let failure = match case.reason_enum.as_str() {
            "reallyme.crypto.v1.CryptoErrorReason" => UpstreamFailure::crypto(
                CryptoErrorReason::from_proto_name(&case.reason).expect("known Crypto reason"),
                context,
            ),
            "reallyme.jose.v1.JoseErrorReason" => UpstreamFailure::jose(
                JoseErrorReason::from_proto_name(&case.reason).expect("known JOSE reason"),
                context,
            ),
            "reallyme.cose.v1.CoseErrorReason" => UpstreamFailure::cose(
                CoseErrorReason::from_proto_name(&case.reason).expect("known COSE reason"),
                context,
            ),
            "reallyme.codec.v1.CodecErrorReason" => UpstreamFailure::codec(
                CodecErrorReason::from_proto_name(&case.reason).expect("known Codec reason"),
                context,
            ),
            _ => panic!("unexpected owner in upstream vectors"),
        };
        assert_eq!(failure.context(), context);
        assert_eq!(IdentityCoreErrorReason::from(failure), context);
        let original: IdentityStackError = failure.into();
        let reinterpreted = failure.with_context(changed_context);
        assert_eq!(reinterpreted.context(), changed_context);
        let forwarded: IdentityStackError = reinterpreted.into();
        assert_eq!(
            forwarded, original,
            "protocol context cannot rewrite component ownership"
        );
        assert_eq!(
            original
                .domain
                .as_known()
                .expect("known domain")
                .proto_name(),
            case.domain
        );
        assert_eq!(original.reason_code, case.reason_code);
        assert!(original.correlation_id.is_empty());
        let wire = original.try_encode_to_vec().expect("encode stack failure");
        let hex: String = wire.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(hex, case.wire_hex);
        assert_eq!(
            IdentityStackError::decode_from_slice(&wire).expect("decode stack failure"),
            original
        );
        checked += 1;
    }
    assert_eq!(checked, 4, "all upstream owners must participate");
}
