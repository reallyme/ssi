// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Borrowed schema decoding retains legacy JSON admission without owned maps.

#![cfg(feature = "generated")]
#![allow(clippy::unwrap_used)]

use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;
use serde::Deserialize;

#[derive(Debug, Deserialize, PartialEq)]
struct Record<'a> {
    #[serde(borrow)]
    text: &'a str,
    maybe: Option<u64>,
    numbers: Vec<u64>,
}

#[derive(Debug, Deserialize, PartialEq)]
enum Choice {
    Unit,
    Newtype(String),
    Tuple(u32, bool),
    Record { value: u32 },
}

fn compare<T: serde::de::DeserializeOwned + PartialEq + core::fmt::Debug>(input: &[u8]) {
    let native: serde_json::Value = serde_json::from_slice(input).unwrap();
    let guarded: LegacyJsonValue = serde_json::from_slice(input).unwrap();
    let expected = T::deserialize(&native);
    let actual = T::deserialize(&guarded);
    assert_eq!(actual.is_ok(), expected.is_ok());
    if let (Ok(actual), Ok(expected)) = (actual, expected) {
        assert_eq!(actual, expected);
    }
}

#[test]
fn borrowed_schema_bridge_preserves_numbers_null_and_container_consumption() {
    for input in [
        b"0".as_slice(),
        b"1.0",
        b"-1",
        b"18446744073709551615",
        b"null",
        b"true",
        b"[]",
        b"{}",
    ] {
        compare::<u64>(input);
        compare::<i64>(input);
        compare::<f64>(input);
        compare::<Option<u64>>(input);
    }
    for input in [
        b"[1,true]".as_slice(),
        b"[1,true,2]",
        b"[1]",
        b"null",
        b"{}",
    ] {
        compare::<(u32, bool)>(input);
    }
    for input in [
        br#""Unit""#.as_slice(),
        br#"{"Unit":null}"#,
        br#"{"Newtype":"text"}"#,
        br#"{"Tuple":[1,true]}"#,
        br#"{"Tuple":[1,true,2]}"#,
        br#"{"Record":{"value":1}}"#,
        br#"{"Record":{"value":1},"Unit":null}"#,
    ] {
        compare::<Choice>(input);
    }
    let input = br#"{"text":"borrowed","maybe":null,"numbers":[0,18446744073709551615]}"#;
    let guarded: LegacyJsonValue = serde_json::from_slice(input).unwrap();
    let decoded = Record::deserialize(&guarded).unwrap();
    assert_eq!(decoded.text, "borrowed");
    assert_eq!(decoded.maybe, None);
    assert_eq!(decoded.numbers, vec![0, u64::MAX]);
    assert!(core::ptr::eq(
        decoded.text.as_ptr(),
        guarded.get("text").unwrap().as_str().unwrap().as_ptr()
    ));
    let duplicate: LegacyJsonValue = serde_json::from_str(r#"{"value":1,"value":2}"#).unwrap();
    assert_eq!(
        duplicate.get("value").and_then(LegacyJsonValue::as_u64),
        Some(2)
    );
    compare::<std::collections::BTreeMap<String, u32>>(br#"{"value":1,"value":2}"#);
    let float: LegacyJsonValue = serde_json::from_str("1.0").unwrap();
    assert_eq!(float.as_u64(), None);
}
