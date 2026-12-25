// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Record parity and fail-closed behavior of the exact-size JSON writer.

#![allow(clippy::unwrap_used)]

use reallyme_ssi_core::encode_json::encode_guarded_json;
use reallyme_ssi_core::validate_json::JsonBoundaryErrorReason;
use reallyme_ssi_proto::generated::legacy_credential::JwkThumbprintProjection;
use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;

#[test]
fn generated_thumbprint_record_retains_its_exact_json() {
    for y in [None, Some("y".repeat(256))] {
        let mut record = JwkThumbprintProjection::default()
            .with_crv("P-256".to_owned())
            .with_kty("EC".to_owned())
            .with_x("x".repeat(256));
        record.y = y.map(Into::into);
        assert_eq!(
            encode_guarded_json(&record).unwrap().as_slice(),
            serde_json::to_vec(&record).unwrap()
        );
    }
}

#[test]
fn limit_counts_encoded_utf8_and_escape_bytes_before_a_second_pass() {
    use reallyme_ssi_core::encode_json::{
        encode_guarded_json_text, encode_guarded_json_with_limit,
    };

    let value = &LegacyJsonValue::from_json_value(&serde_json::json!("é\n"));
    let expected = "\"é\\n\"";
    let limit = expected.len();
    let bytes = encode_guarded_json_with_limit(value, limit).unwrap();
    assert_eq!(bytes.as_slice(), expected.as_bytes());
    assert_eq!(
        encode_guarded_json_text(value, limit).unwrap().as_str(),
        expected
    );
    for too_small in [0, limit - 1] {
        let error = encode_guarded_json_text(value, too_small).unwrap_err();
        assert_eq!(error.reason, JsonBoundaryErrorReason::InvalidDocument);
        let error = encode_guarded_json_with_limit(value, too_small).unwrap_err();
        assert_eq!(error.reason, JsonBoundaryErrorReason::InvalidDocument);
    }
}
