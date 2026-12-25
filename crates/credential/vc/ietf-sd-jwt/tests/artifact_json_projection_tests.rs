// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Stable JSON bytes and admission for public artifact records.

#![allow(clippy::unwrap_used)]

use identity_vc_ietf_sd_jwt::{DisclosureRecord, SdJwtArtifact, SdJwtDisclosure};
use reallyme_ssi_proto::generated::legacy_credential::{
    LegacyDisclosureRecord, LegacySdJwtDisclosure,
};

#[test]
fn artifact_and_disclosure_records_keep_exact_legacy_json() {
    let json =
        r#"{"path":"private claim","encoded":"private disclosure","digest":"private digest"}"#;
    let wire: LegacyDisclosureRecord = serde_json::from_str(json).unwrap();
    let record = DisclosureRecord::from(&wire);
    assert_eq!(
        serde_json::to_string(&LegacyDisclosureRecord::from(&record)).unwrap(),
        json
    );
    for json in [
        r#"{"issuer_signed_jwt":"issuer.jwt.signature","disclosures":["first","second"],"kb_jwt":null,"records":[{"path":"private claim","encoded":"first","digest":"digest"}]}"#,
        r#"{"issuer_signed_jwt":"issuer.jwt.signature","disclosures":[],"kb_jwt":"key.binding.jwt","records":[]}"#,
    ] {
        let artifact = SdJwtArtifact::from_json_string(json).unwrap();
        assert_eq!(artifact.to_json_string().unwrap().as_str(), json);
    }
    let absent = SdJwtArtifact::from_json_string(
        r#"{"issuer_signed_jwt":"issuer.jwt.signature","disclosures":[],"records":[]}"#,
    )
    .unwrap();
    assert_eq!(
        absent.to_json_string().unwrap().as_str(),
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
        assert!(SdJwtArtifact::from_json_string(json).is_err());
    }
}

#[test]
fn public_disclosure_record_preserves_json_value_semantics_and_bytes() {
    for json in [
        "null",
        "18446744073709551615",
        r#"{"z":["private",-0.0,9007199254740993],"a":true}"#,
    ] {
        let received = format!(r#"{{"salt_b64u":"salt","key":"private claim","value":{json}}}"#);
        let wire: LegacySdJwtDisclosure = serde_json::from_str(&received).unwrap();
        let disclosure = SdJwtDisclosure::try_from(&wire).unwrap();
        let expected_value: serde_json::Value = serde_json::from_str(json).unwrap();
        assert_eq!(
            serde_json::to_value(&disclosure.value).unwrap(),
            expected_value
        );
        // Re-encoding through a map may reorder the original disclosure members.
        assert_eq!(
            serde_json::to_string(&LegacySdJwtDisclosure::from(&disclosure)).unwrap(),
            received
        );
    }
    for json in [
        r#"{"salt_b64u":"salt","key":"private claim","value":{"last":"old","first":"one","last":"new"}}"#,
        r#"{"salt_b64u":"salt","key":"private claim"}"#,
        r#"{"salt_b64u":"salt","key":null,"value":"private"}"#,
        r#"{"salt_b64u":"salt","key":"private","value":["early",]}"#,
    ] {
        assert!(serde_json::from_str::<LegacySdJwtDisclosure>(json).is_err());
    }
}
