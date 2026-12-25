// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Lossless value semantics and generated ownership at OAuth's JWK boundary.

#![cfg(feature = "generated")]
#![allow(clippy::unwrap_used)]

use buffa::Message;
use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;
use serde_json::Value;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[test]
fn json_numbers_and_public_map_order_survive_generated_binary_round_trips() {
    for json in [
        "null",
        "true",
        "false",
        "18446744073709551615",
        "9007199254740993",
        "-9223372036854775808",
        "-0.0",
        "1.25",
        r#"["private",18446744073709551615,null,{"z":1,"a":2}]"#,
        r#"{"z":18446744073709551615,"a":"private","nested":[false,{"unicode":"é\n"}]}"#,
        r#"{"last":"new","first":"one"}"#,
    ] {
        let expected: Value = serde_json::from_str(json).unwrap();
        let decoded: LegacyJsonValue = serde_json::from_str(json).unwrap();
        assert_eq!(serde_json::to_value(&decoded).unwrap(), expected);
        let binary = decoded.encode_to_vec();
        let restored = LegacyJsonValue::decode_from_slice(&binary).unwrap();
        assert_eq!(restored, decoded);
        assert_eq!(serde_json::to_value(restored).unwrap(), expected);

        let projection = LegacyJsonValue::from_json_value(&expected);
        assert_eq!(
            serde_json::to_string(&projection).unwrap(),
            serde_json::to_string(&expected).unwrap()
        );
    }
}

#[test]
fn malformed_and_excessively_nested_json_is_rejected() {
    assert!(serde_json::from_str::<LegacyJsonValue>(
        r#"{"last":"old","first":"one","last":"new"}"#
    )
    .is_err());
    for json in [
        r#"{"early":"private","late":["partial",]}"#,
        r#"{"early":"private","late":"\uD800"}"#,
        "[18446744073709551616,1e400]",
        "[true",
    ] {
        assert!(serde_json::from_str::<Value>(json).is_err());
        assert!(serde_json::from_str::<LegacyJsonValue>(json).is_err());
    }
    let nested = format!("{}null{}", "[".repeat(129), "]".repeat(129));
    assert!(serde_json::from_str::<Value>(&nested).is_err());
    assert!(serde_json::from_str::<LegacyJsonValue>(&nested).is_err());
    assert!(LegacyJsonValue::decode_from_slice(&[0x32, 0x05, b'x']).is_err());
}

#[test]
fn nested_values_use_generated_wiping_owners_and_redacted_diagnostics() {
    fn assert_owner<T: Zeroize + ZeroizeOnDrop>() {}
    assert_owner::<LegacyJsonValue>();
    let mut value: LegacyJsonValue =
        serde_json::from_str(r#"{"private name":["private text",42]}"#).unwrap();
    let diagnostic = format!("{value:?}");
    assert!(!diagnostic.contains("private name"));
    assert!(!diagnostic.contains("private text"));
    value.zeroize();
    assert!(value.kind.is_none());
}
