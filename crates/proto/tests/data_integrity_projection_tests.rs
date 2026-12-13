// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Generated records preserve the existing cryptosuite signing bytes.

#![cfg(feature = "generated")]
#![allow(clippy::unwrap_used)]

use reallyme_ssi_proto::generated::legacy_did_attestation::{
    LegacyDataIntegrityHeader, LegacyDataIntegrityPayload,
};

#[test]
fn payload_matches_legacy_tuple_for_all_json_escape_forms() {
    for current in ["cid", "é", "\\\"\n\r\t\u{0000}\u{0008}\u{000c}"] {
        for created in ["2026-01-01T00:00:00Z", "é", "\u{0000}\n\\\""] {
            let value = LegacyDataIntegrityPayload::default()
                .with_current_core(current.to_owned())
                .with_created(created.to_owned());
            assert_eq!(
                serde_json::to_vec(&value).unwrap(),
                serde_json::to_vec(&(current, created)).unwrap()
            );
        }
    }
}

#[test]
fn generated_header_keeps_exact_legacy_bytes_and_strict_members() {
    let header = LegacyDataIntegrityHeader::default().with_alg("ES256".to_owned());
    assert_eq!(serde_json::to_vec(&header).unwrap(), br#"{"alg":"ES256"}"#);
    for json in [
        r#"{"alg":"ES256","kid":"other"}"#,
        r#"{"alg":"ES256","alg":"ES256"}"#,
        r#"{"alg":null}"#,
        r#"{"alg":true}"#,
        r#"{}"#,
    ] {
        assert!(serde_json::from_str::<LegacyDataIntegrityHeader>(json).is_err());
    }
}
