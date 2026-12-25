// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{validate_json, JsonBoundaryError, JsonBoundaryErrorReason};

#[test]
fn accepts_nested_unique_names_and_scalar_types() {
    assert_eq!(
        validate_json(br#"{"a":[null,true,1,-1,1.5,"x",{"a":2}]}"#),
        Ok(())
    );
}

#[test]
fn rejects_ambiguous_malformed_and_unbounded_documents() {
    let invalid = Err(JsonBoundaryError {
        reason: JsonBoundaryErrorReason::InvalidDocument,
    });
    for input in [
        br#"{"id":1,"id":2}"#.as_slice(),
        br#"{"id":1,"\u0069d":2}"#,
        br#"[{"key":{"x":1,"x":2}}]"#,
        br#"{} {}"#,
        br#"{"x":}"#,
        b"",
    ] {
        assert_eq!(validate_json(input), invalid);
    }
    assert_eq!(
        validate_json(format!("{}0{}", "[".repeat(34), "]".repeat(34)).as_bytes()),
        invalid
    );
    assert_eq!(validate_json(&vec![b' '; 1_048_577]), invalid);
    assert_eq!(
        validate_json(format!("[{}0]", "0,".repeat(16_384)).as_bytes()),
        invalid
    );
}

#[test]
fn shared_decoder_preserves_the_document_budgets() {
    let array = format!("[{}0]", "0,".repeat(16_382));
    assert!(validate_json(array.as_bytes()).is_ok());
    let array = format!("[{}0]", "0,".repeat(16_383));
    assert!(validate_json(array.as_bytes()).is_err());

    let inner = "x".repeat(1_048_576 - 2 - 64);
    let largest = format!("{}\"{inner}\"{}", "[".repeat(32), "]".repeat(32));
    assert!(validate_json(largest.as_bytes()).is_ok());
    assert!(validate_json(format!("{largest} ").as_bytes()).is_err());
    assert!(validate_json(format!("{}{}", "[".repeat(33), "]".repeat(33)).as_bytes()).is_err());
}

#[test]
fn guarded_projection_rejects_ambiguity_before_exporting_values(
) -> Result<(), super::JsonBoundaryError> {
    use super::decode_guarded_json;
    for invalid in [
        br#"{"nested":{"x":1,"\u0078":2}}"#.as_slice(),
        b"null true",
        b"[1e9999]",
    ] {
        assert!(decode_guarded_json(invalid).is_err());
    }
    let tree = decode_guarded_json(b"[18446744073709551615,-9223372036854775808,-0.0]")?;
    use reallyme_ssi_proto::generated::json::json_value::Kind;
    assert!(matches!(tree.as_array(), Some([first, second, third])
        if first.as_u64() == Some(u64::MAX)
        && matches!(second.kind, Some(Kind::SignedValue(i64::MIN)))
        && third.as_f64().is_some_and(f64::is_sign_negative)));
    Ok(())
}

#[test]
fn ordered_document_preserves_arrays_and_rejects_ambiguous_members() -> Result<(), JsonBoundaryError>
{
    use super::decode_ordered_document;
    let first = decode_ordered_document(br#"{"b":[2,{"y":1,"x":0}],"a":true}"#)?;
    let reordered = decode_ordered_document(br#"{"a":true,"b":[2,{"x":0,"y":1}]}"#)?;
    let reversed = decode_ordered_document(br#"{"a":true,"b":[{"x":0,"y":1},2]}"#)?;
    assert_eq!(first, reordered);
    assert_ne!(first, reversed);
    assert!(decode_ordered_document(br#"{"b":[{"y":1,"\u0079":0}]}"#).is_err());
    Ok(())
}
