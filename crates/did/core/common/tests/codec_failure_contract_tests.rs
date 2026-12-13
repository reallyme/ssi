// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Legacy native scalar failures must agree with Codec's authoritative dispatcher.

use buffa::{Enumeration, Message};
use reallyme_codec::{base64, base64url, operation_contract::process_operation_response_json};
use reallyme_codec_proto::generated::proto::reallyme::codec::v1::{
    codec_api_error, codec_api_operation_response, CodecApiOperationResponse,
};
use reallyme_ssi_core::map_codec_error;
use reallyme_ssi_proto::{
    generated::proto::reallyme::{
        identity::common::v1::{IdentityStackError, IdentityStackErrorDomain},
        identity_core::v1::IdentityCoreErrorReason,
    },
    upstream_failure::CodecErrorReason,
};

#[test]
#[allow(clippy::expect_used, clippy::panic)]
fn native_base_errors_match_the_shared_codec_dispatcher() {
    let context = IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_INVALID_ENCODING;
    let base64_error = base64::base64_to_bytes("%").expect_err("invalid Base64 alphabet");
    let base64url_error =
        base64url::base64url_to_bytes("%").expect_err("invalid Base64URL alphabet");
    let output_limit_error = base64::base64_to_bytes_with_limits(
        "TQ==",
        &base64::Base64DecodeLimits {
            encoded_input_bytes: Some(4),
            decoded_output_bytes: Some(0),
        },
    )
    .expect_err("one decoded byte exceeds zero output budget");
    let input_limit_error = base64::base64_to_bytes_with_limits(
        "TQ==",
        &base64::Base64DecodeLimits {
            encoded_input_bytes: Some(3),
            decoded_output_bytes: Some(1),
        },
    )
    .expect_err("four encoded bytes exceed three-byte input budget");
    let invalid_limit_error = base64::base64_to_bytes_with_limits(
        "TQ==",
        &base64::Base64DecodeLimits {
            encoded_input_bytes: Some(u64::MAX),
            decoded_output_bytes: Some(1),
        },
    )
    .expect_err("wire limit exceeds either platform's addressable buffer size");
    let cases = [
        (
            br#"{"base64Decode":{"value":"%"}}"#.as_slice(),
            map_codec_error::base64(base64_error, context),
        ),
        (
            br#"{"base64urlDecode":{"value":"%"}}"#.as_slice(),
            map_codec_error::base64url(base64url_error, context),
        ),
        (
            br#"{"base64DecodeWithLimits":{"value":"TQ==","limits":{"encodedInputBytes":"4","decodedOutputBytes":"0"}}}"#.as_slice(),
            map_codec_error::base64(output_limit_error, context),
        ),
        (
            br#"{"base64DecodeWithLimits":{"value":"TQ==","limits":{"encodedInputBytes":"3","decodedOutputBytes":"1"}}}"#.as_slice(),
            map_codec_error::base64(input_limit_error, context),
        ),
        (
            br#"{"base64DecodeWithLimits":{"value":"TQ==","limits":{"encodedInputBytes":"18446744073709551615","decodedOutputBytes":"1"}}}"#.as_slice(),
            map_codec_error::base64(invalid_limit_error, context),
        ),
    ];
    for (request, failure) in cases {
        let response = process_operation_response_json(request);
        let decoded =
            CodecApiOperationResponse::decode_from_slice(&response).expect("decode owner response");
        let Some(codec_api_operation_response::Outcome::Error(error)) = decoded.outcome.as_ref()
        else {
            panic!("owner must reject invalid alphabet");
        };
        let Some(codec_api_error::Error::BaseEncoding(error)) = error.error.as_ref() else {
            panic!("owner must classify a scalar encoding error");
        };
        let original = error.reason.as_known().expect("known owner reason");
        let stack: IdentityStackError = failure.into();
        assert_eq!(
            stack.domain,
            IdentityStackErrorDomain::IDENTITY_STACK_ERROR_DOMAIN_CODEC
        );
        assert_eq!(
            stack.reason_code,
            u32::try_from(original.to_i32()).expect("non-negative owner reason")
        );
        assert!(stack.correlation_id.is_empty());
        assert_eq!(failure.context(), context);
    }
}

#[test]
#[allow(clippy::expect_used)]
fn scalar_resource_limits_keep_the_schema_reason() {
    let context = IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_RESOURCE_LIMIT_EXCEEDED;
    let failures = [
        map_codec_error::base64(base64::Base64Error::InputTooLarge, context),
        map_codec_error::base64url(base64url::Base64UrlError::InputTooLarge, context),
    ];
    for failure in failures {
        let stack: IdentityStackError = failure.into();
        assert_eq!(
            stack.reason_code,
            u32::try_from(CodecErrorReason::CODEC_ERROR_REASON_BASE_INPUT_TOO_LARGE.to_i32())
                .expect("non-negative owner reason")
        );
        assert_eq!(failure.context(), context);
    }
}
