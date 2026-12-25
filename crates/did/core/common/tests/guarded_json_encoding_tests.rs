// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The protected writer preserves the existing JSON representation exactly.

#![allow(clippy::unwrap_used)]

use reallyme_ssi_core::encode_json::encode_guarded_json;
use reallyme_ssi_proto::generated::json::JsonValue;

#[test]
fn protected_output_matches_legacy_json_for_scalars_and_nested_values() {
    let values = [
        serde_json::json!(null),
        serde_json::json!(true),
        serde_json::json!(u64::MAX),
        serde_json::json!(i64::MIN),
        serde_json::json!(-0.0),
        serde_json::json!(1.2345678901234567e-100),
        serde_json::json!("é\u{0000}\n\t\\\""),
        serde_json::json!({"z": [0, null, false], "a": {"long": "private".repeat(1024)}}),
    ];
    for value in values {
        let generated = serde_json::from_value::<JsonValue>(value.clone()).unwrap();
        let encoded = encode_guarded_json(&generated).unwrap();
        assert_eq!(encoded.as_slice(), serde_json::to_vec(&value).unwrap());
    }
}
