// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Stable JSON bytes and admission for public artifact records.

#![allow(clippy::unwrap_used)]

use identity_vc_ietf_sd_jwt::{DisclosureRecord, SdJwtArtifact, SdJwtDisclosure};

#[test]
fn artifact_and_disclosure_records_keep_exact_legacy_json() {
    let json =
        r#"{"path":"private claim","encoded":"private disclosure","digest":"private digest"}"#;
    let record: DisclosureRecord = serde_json::from_str(json).unwrap();
    assert_eq!(serde_json::to_string(&record).unwrap(), json);
    for json in [
        r#"{"issuer_signed_jwt":"issuer.jwt.signature","disclosures":["first","second"],"kb_jwt":null,"records":[{"path":"private claim","encoded":"first","digest":"digest"}]}"#,
        r#"{"issuer_signed_jwt":"issuer.jwt.signature","disclosures":[],"kb_jwt":"key.binding.jwt","records":[]}"#,
    ] {
        let artifact: SdJwtArtifact = serde_json::from_str(json).unwrap();
        assert_eq!(serde_json::to_string(&artifact).unwrap(), json);
    }
    let absent: SdJwtArtifact = serde_json::from_str(
        r#"{"issuer_signed_jwt":"issuer.jwt.signature","disclosures":[],"records":[]}"#,
    )
    .unwrap();
    assert_eq!(
        serde_json::to_string(&absent).unwrap(),
        r#"{"issuer_signed_jwt":"issuer.jwt.signature","disclosures":[],"kb_jwt":null,"records":[]}"#
    );
}

#[test]
fn artifact_rejects_missing_duplicate_and_partial_nested_fields() {
    for json in [
        r#"{"issuer_signed_jwt":"private","disclosures":null,"records":[]}"#,
        r#"{"issuer_signed_jwt":"private","disclosures":["first",null],"records":[]}"#,
        r#"{"issuer_signed_jwt":"private","disclosures":[],"records":[{"path":"private","encoded":null,"digest":"digest"}]}"#,
        r#"{"issuer_signed_jwt":"private","disclosures":[]}"#,
        r#"{"issuer_signed_jwt":"first","issuer_signed_jwt":"second","disclosures":[],"records":[]}"#,
    ] {
        assert!(serde_json::from_str::<SdJwtArtifact>(json).is_err());
    }
}

#[test]
fn public_disclosure_record_preserves_json_value_semantics_and_bytes() {
    for json in [
        "null",
        "18446744073709551615",
        r#"{"z":["private",-0.0,9007199254740993],"a":true}"#,
        r#"{"last":"old","first":"one","last":"new"}"#,
    ] {
        let received = format!(r#"{{"salt_b64u":"salt","key":"private claim","value":{json}}}"#);
        let disclosure: SdJwtDisclosure = serde_json::from_str(&received).unwrap();
        let expected_value: serde_json::Value = serde_json::from_str(json).unwrap();
        assert_eq!(disclosure.value, expected_value);
        let expected = format!(
            r#"{{"salt_b64u":"salt","key":"private claim","value":{}}}"#,
            serde_json::to_string(&expected_value).unwrap()
        );
        assert_eq!(serde_json::to_string(&disclosure).unwrap(), expected);
    }
    for json in [
        r#"{"salt_b64u":"salt","key":"private claim"}"#,
        r#"{"salt_b64u":"salt","key":null,"value":"private"}"#,
        r#"{"salt_b64u":"salt","key":"private","value":["early",]}"#,
    ] {
        assert!(serde_json::from_str::<SdJwtDisclosure>(json).is_err());
    }
}
