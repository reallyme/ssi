// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Tests for the draft-21 status-list aggregation wire boundary.

#![allow(clippy::expect_used)]

use reallyme_credential_status::{
    parse_token_status_list_aggregation, TokenStatusListAggregationError as Error,
    MAX_STATUS_AGGREGATION_BYTES, MAX_STATUS_AGGREGATION_URIS, MAX_STATUS_AGGREGATION_URI_BYTES,
};

#[test]
fn preserves_uri_spelling_and_order_and_accepts_extensions() {
    let document = br#"{
        "status_lists": [
            "https://EXAMPLE.com/a%2fb",
            "urn:example:status",
            "https://EXAMPLE.com/a%2fb"
        ],
        "extension": {"count":3}
    }"#;
    let parsed = parse_token_status_list_aggregation(document).expect("valid aggregation");
    assert_eq!(
        parsed.status_lists().collect::<Vec<_>>(),
        [
            "https://EXAMPLE.com/a%2fb",
            "urn:example:status",
            "https://EXAMPLE.com/a%2fb"
        ]
    );
    let empty =
        parse_token_status_list_aggregation(br#"{"status_lists":[]}"#).expect("empty aggregation");
    assert_eq!(empty.status_lists().len(), 0);
}

#[test]
fn rejects_duplicate_fields_after_decoding_their_names() {
    for document in [
        br#"{"status_lists":[],"status_lists":[]}"#.as_slice(),
        br#"{"status_lists":[],"status\u005flists":[]}"#,
        br#"{"status_lists":[],"ext":{"policy":true,"polic\u0079":false}}"#,
    ] {
        assert!(matches!(
            parse_token_status_list_aggregation(document),
            Err(Error::DuplicateField)
        ));
    }
}

#[test]
fn rejects_wrong_json_shapes_trailing_values_and_nonstrings() {
    for document in [
        b"".as_slice(),
        br#"{}"#,
        br#"[["https://example.com/"]]"#,
        br#"{"status_lists":{"0":"https://example.com/"}}"#,
        br#"{"status_lists":null}"#,
        br#"{"status_lists":[null]}"#,
        br#"{"status_lists":[17]}"#,
        br#"{"status_lists":[]} {}"#,
        b"{\"status_lists\":[\"\xff\"]}",
    ] {
        assert!(matches!(
            parse_token_status_list_aggregation(document),
            Err(Error::MalformedDocument)
        ));
    }
}

#[test]
fn rejects_relative_references_and_malformed_uri_syntax() {
    for reference in [
        "",
        "//example.com/list",
        "/status/list",
        "https://exam ple.com/list",
        "https://example.com/%GG",
        "https://example.com/ſ",
        "https://example.com/\nlist",
        "https:\\example.com\\list",
    ] {
        let document = serde_json::json!({"status_lists":[reference]}).to_string();
        assert!(matches!(
            parse_token_status_list_aggregation(document.as_bytes()),
            Err(Error::InvalidUri)
        ));
    }
}

#[test]
fn accepts_exact_limits_and_rejects_oversized_input_arrays_and_strings() {
    let byte_limit = usize::try_from(MAX_STATUS_AGGREGATION_BYTES).expect("byte limit fits");
    let uri_limit = usize::try_from(MAX_STATUS_AGGREGATION_URI_BYTES).expect("URI limit fits");
    let uri_count = usize::try_from(MAX_STATUS_AGGREGATION_URIS).expect("entry limit fits");

    let mut padded = br#"{"status_lists":[]}"#.to_vec();
    padded.resize(byte_limit, b' ');
    assert!(parse_token_status_list_aggregation(&padded).is_ok());
    padded.push(b' ');
    assert!(matches!(
        parse_token_status_list_aggregation(&padded),
        Err(Error::ResourceLimit)
    ));

    let mut references = vec!["urn:example:status"; uri_count];
    let document = serde_json::json!({"status_lists":references}).to_string();
    let parsed =
        parse_token_status_list_aggregation(document.as_bytes()).expect("array at entry limit");
    assert_eq!(parsed.status_lists().len(), uri_count);
    references.push("urn:example:next");
    let document = serde_json::json!({"status_lists":references}).to_string();
    assert!(matches!(
        parse_token_status_list_aggregation(document.as_bytes()),
        Err(Error::ResourceLimit)
    ));

    let prefix = "urn:";
    let tail = uri_limit.checked_sub(prefix.len()).expect("prefix fits");
    let mut uri = format!("{prefix}{}", "x".repeat(tail));
    let document = serde_json::json!({"status_lists":[uri]}).to_string();
    assert!(parse_token_status_list_aggregation(document.as_bytes()).is_ok());
    uri.push('x');
    let document = serde_json::json!({"status_lists":[uri]}).to_string();
    assert!(matches!(
        parse_token_status_list_aggregation(document.as_bytes()),
        Err(Error::ResourceLimit)
    ));
}

#[test]
fn bounds_nesting_in_ignored_members() {
    let document = br#"{"status_lists":[],"extension":[[[[[[[[[]]]]]]]]]}"#;
    assert!(matches!(
        parse_token_status_list_aggregation(document),
        Err(Error::ResourceLimit)
    ));
}
