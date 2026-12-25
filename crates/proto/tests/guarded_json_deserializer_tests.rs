// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Borrowed schema decoding preserves JSON types without owned maps.

#![cfg(feature = "generated")]
#![allow(clippy::unwrap_used)]

use reallyme_ssi_proto::generated::json::JsonValue;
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
    let guarded: JsonValue = serde_json::from_slice(input).unwrap();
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
    let guarded: JsonValue = serde_json::from_slice(input).unwrap();
    let decoded = Record::deserialize(&guarded).unwrap();
    assert_eq!(decoded.text, "borrowed");
    assert_eq!(decoded.maybe, None);
    assert_eq!(decoded.numbers, vec![0, u64::MAX]);
    assert!(core::ptr::eq(
        decoded.text.as_ptr(),
        guarded.get("text").unwrap().as_str().unwrap().as_ptr()
    ));
    for duplicate in [
        r#"{"value":1,"value":2}"#,
        r#"{"value":1,"\u0076alue":2}"#,
        r#"[{"nested":{"a":1,"a":2}}]"#,
    ] {
        assert!(serde_json::from_str::<JsonValue>(duplicate).is_err());
    }
    compare::<std::collections::BTreeMap<String, u32>>(br#"{"value":1,"other":2}"#);
    let float: JsonValue = serde_json::from_str("1.0").unwrap();
    assert_eq!(float.as_u64(), None);
}

mod codec_projection {
    use super::JsonValue;
    use reallyme_codec_proto::generated::proto::reallyme::codec::v1::{
        codec_json_value::Kind, CodecErrorReason as Reason, CodecJsonArray, CodecJsonDecodeResult,
        CodecJsonMember, CodecJsonObject, CodecJsonValue,
    };

    fn project(kind: Kind) -> Result<JsonValue, Reason> {
        let decoded =
            CodecJsonDecodeResult::default().with_value(CodecJsonValue::default().with_kind(kind));
        JsonValue::try_from(&decoded)
    }

    #[test]
    fn numbers_retain_integer_precision_and_signed_zero() {
        let number = |text: &str| project(Kind::NumberText(text.to_owned().into())).unwrap();
        assert_eq!(number("18446744073709551615").as_u64(), Some(u64::MAX));
        assert_eq!(
            serde_json::to_value(number("-9223372036854775808"))
                .unwrap()
                .as_i64(),
            Some(i64::MIN)
        );
        assert_eq!(number("1.0").as_u64(), None);
        assert!(serde_json::to_value(number("-0"))
            .unwrap()
            .as_f64()
            .unwrap()
            .is_sign_negative());
        for text in [
            "01", "-01", "+3", "1e500", "NaN", "null", "", " 1", "0 ", "1.", "1e+", "0 1", "[1]",
        ] {
            assert!(project(Kind::NumberText(text.to_owned().into())).is_err());
        }
    }

    #[test]
    fn integer_overflow_never_falls_back_to_a_rounded_identifier() {
        for text in ["18446744073709551616", "-9223372036854775809"] {
            assert!(project(Kind::NumberText(text.to_owned().into())).is_err());
        }
    }

    #[test]
    fn oversized_containers_are_rejected_before_projecting_children() {
        let mut array = CodecJsonArray::default();
        for _ in 0..=65_536 {
            array.values.push(CodecJsonValue::default());
        }
        assert!(matches!(
            project(Kind::ArrayValue(Box::new(array))),
            Err(Reason::CODEC_ERROR_REASON_CANONICAL_JSON_ENTRY_LIMIT)
        ));
    }

    #[test]
    fn missing_fields_and_duplicate_members_are_not_projected() {
        assert!(JsonValue::try_from(&CodecJsonDecodeResult::default()).is_err());
        let mut object = CodecJsonObject::default();
        object
            .members
            .push(CodecJsonMember::default().with_name("claim"));
        assert!(project(Kind::ObjectValue(Box::new(object))).is_err());
        let mut object = CodecJsonObject::default();
        for flag in [true, false] {
            object.members.push(
                CodecJsonMember::default()
                    .with_name("claim")
                    .with_value(CodecJsonValue::default().with_kind(Kind::BoolValue(flag))),
            );
        }
        assert!(matches!(
            project(Kind::ObjectValue(Box::new(object))),
            Err(Reason::CODEC_ERROR_REASON_CANONICAL_JSON_DUPLICATE_PROPERTY)
        ));
    }

    #[test]
    fn manually_constructed_results_cannot_exceed_codec_depth() {
        let nested = |depth| {
            let mut kind = Kind::NullValue(Box::default());
            for _ in 0..depth {
                let mut array = CodecJsonArray::default();
                array.values.push(CodecJsonValue::default().with_kind(kind));
                kind = Kind::ArrayValue(Box::new(array));
            }
            project(kind)
        };
        assert!(nested(64).is_ok());
        assert!(matches!(
            nested(65),
            Err(Reason::CODEC_ERROR_REASON_CANONICAL_JSON_DEPTH_LIMIT)
        ));
    }
}

#[test]
fn constructed_objects_cannot_serialize_missing_or_ambiguous_members() {
    use reallyme_ssi_proto::generated::json::{json_value::Kind, JsonMember, JsonObject};
    for missing in [true, false] {
        let mut object = JsonObject::default();
        let entry = JsonMember::default().with_name("claim");
        if missing {
            object.members.push(entry);
        } else {
            let value = JsonValue::default().with_kind(Kind::NullValue(true));
            let member = entry.with_value(value);
            object.members.push(member.clone());
            object.members.push(member);
        }
        let value = JsonValue::default().with_kind(Kind::ObjectValue(Box::new(object)));
        assert!(serde_json::to_vec(&value).is_err());
        assert!(std::collections::BTreeMap::<String, Option<bool>>::deserialize(&value).is_err());
    }
}

#[test]
fn malformed_scalars_cannot_be_coerced_to_null() {
    use reallyme_ssi_proto::generated::json::json_value::Kind;
    for value in [
        JsonValue::default(),
        JsonValue::default().with_kind(Kind::NullValue(false)),
        JsonValue::default().with_kind(Kind::RealValue(f64::NAN)),
        JsonValue::default().with_kind(Kind::RealValue(f64::INFINITY)),
        JsonValue::default().with_kind(Kind::RealValue(f64::NEG_INFINITY)),
    ] {
        assert!(serde_json::to_vec(&value).is_err());
        assert!(Option::<f64>::deserialize(&value).is_err());
        assert!(JsonValue::deserialize(&value).is_err());
    }
    let null = JsonValue::default().with_kind(Kind::NullValue(true));
    assert_eq!(serde_json::to_vec(&null).unwrap(), b"null");
    assert_eq!(Option::<f64>::deserialize(&null).unwrap(), None);
}

#[test]
fn ambiguous_names_cannot_be_read_or_modified_by_key() {
    use reallyme_ssi_proto::generated::json::{JsonMember, JsonObject};
    let mut object = JsonObject::default();
    for text in ["first", "second"] {
        object.members.push(
            JsonMember::default()
                .with_name("id")
                .with_value(JsonValue::from(text.to_owned())),
        );
    }
    let original = object.clone();
    assert!(object.get("id").is_none());
    assert!(object.get_mut("id").is_none());
    assert!(object.remove("id").is_none());
    assert!(object
        .insert("id".to_owned(), JsonValue::from("third".to_owned()))
        .is_none());
    assert_eq!(object, original);
}
