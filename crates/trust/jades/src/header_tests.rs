// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::unwrap_used)]

use super::parse_protected_header;
use crate::{JadesErrorReason, JadesSignatureAlgorithm};

#[test]
fn generated_header_retains_etsi_member_names_and_presence() {
    let header = parse_protected_header(br#"{"alg":"ES256","x5c":["certificate"],"x5t#S256":"digest","x5t#o":{"digAlg":"sha-384","digVal":"other digest"},"sigX5ts":[{"digAlg":"sha-256","digVal":"first"},{"digAlg":"sha-384","digVal":"second"}],"iat":123,"sigT":"2026-01-01T00:00:00Z","unknown":true}"#).unwrap();
    assert_eq!(
        header.signature_algorithm().unwrap(),
        JadesSignatureAlgorithm::Es256
    );
    assert!(header.has_signing_certificate_reference());
    assert_eq!(header.x5c.values.len(), 1);
    assert_eq!(header.x5t_o.algorithm.as_ref(), "sha-384");
    assert_eq!(header.sig_x5ts.values.len(), 2);
    assert_eq!(header.issued_at, Some(123));
    let empty = parse_protected_header(br#"{"alg":"EdDSA"}"#).unwrap();
    assert!(!empty.has_signing_certificate_reference());
    assert!(!empty.x5c.is_set());
    let present_empty = parse_protected_header(br#"{"alg":"ES256","x5c":[]}"#).unwrap();
    assert!(present_empty.x5c.is_set());
    assert!(present_empty.x5c.values.is_empty());
}

#[test]
fn generated_header_preserves_null_duplicate_and_directive_rejection() {
    for json in [
        r#"{"alg":null}"#,
        r#"{"alg":"ES256","x5c":null}"#,
        r#"{"alg":"ES256","x5t#S256":null}"#,
        r#"{"alg":"ES256","x5t#o":null}"#,
        r#"{"alg":"ES256","sigX5ts":null}"#,
        r#"{"alg":"ES256","iat":null}"#,
        r#"{"alg":"ES256","sigT":null}"#,
        r#"{"alg":"ES256","x5c":["early",null]}"#,
        r#"{"alg":"ES256","alg":"EdDSA"}"#,
        r#"{"alg":"ES256","unknown":1,"unknown":2}"#,
        r#"{"alg":"ES256","x5t#o":{"digAlg":"sha-384","digVal":"first","digVal":"second"}}"#,
        r#"{"alg":"ES256","x5t#o":{"digAlg":"sha-384","digVal":"digest","unknown":true}}"#,
        r#"{"alg":"ES256","ext":{"a":0,"\u0061":1}}"#,
        r#"{"alg":"ES256","\u0063rit":[]}"#,
        r#"{"alg":"ES256","crit":[]}"#,
        r#"{"alg":"ES256","b64":true}"#,
        r#"{"alg":"ES256","jwk":{}}"#,
        r#"{"alg":"ES256","x5t":"forbidden SHA-1 reference"}"#,
        r#"["ES256"]"#,
    ] {
        let error = parse_protected_header(json.as_bytes()).err().unwrap();
        assert_eq!(error.reason(), JadesErrorReason::InvalidProtectedHeader);
    }
}

#[test]
fn bounded_header_checks_still_cover_unknown_parameters() {
    let mut value = serde_json::Map::new();
    for index in 0..32 {
        value.insert(format!("unknown_{index}"), serde_json::Value::Null);
    }
    let bytes = serde_json::to_vec(&value).unwrap();
    assert!(parse_protected_header(&bytes).is_ok());
    value.insert("too_many".to_owned(), serde_json::Value::Null);
    assert!(parse_protected_header(&serde_json::to_vec(&value).unwrap()).is_err());
    let key = "x".repeat(65);
    let value = serde_json::json!({key: null});
    assert!(parse_protected_header(&serde_json::to_vec(&value).unwrap()).is_err());
}
