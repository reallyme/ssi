// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Legacy registration and client-status wire compatibility and admission.

#![cfg(feature = "generated")]
#![allow(clippy::unwrap_used)]

use reallyme_ssi_proto::generated::{
    legacy_oauth::LegacyClientInstanceStatusClaims,
    legacy_registration::{
        LegacyServiceReferenceIdentifier, LegacyServiceRegistrationLifecycle,
        ServiceRegistrationStatus,
    },
};

#[test]
fn service_references_preserve_both_legacy_json_shapes() {
    for json in [
        r#""certificate-identifier""#,
        r#"[{"identifier":"rp-identifier","type":"PID"}]"#,
        r#"[]"#,
    ] {
        let wire: LegacyServiceReferenceIdentifier = serde_json::from_str(json).unwrap();
        assert_eq!(serde_json::to_string(&wire).unwrap(), json);
    }
    for json in [
        "null",
        "false",
        r#"{"identifier":"rp","type":"PID"}"#,
        r#"[{"identifier":"rp"}]"#,
        r#"[{"identifier":"rp","type":"PID","extra":true}]"#,
        r#"[{"identifier":"rp","identifier":"other","type":"PID"}]"#,
    ] {
        assert!(serde_json::from_str::<LegacyServiceReferenceIdentifier>(json).is_err());
    }
}

#[test]
fn lifecycle_retains_legacy_member_names_order_and_omissions() {
    let wire = LegacyServiceRegistrationLifecycle {
        status: ServiceRegistrationStatus::SERVICE_REGISTRATION_STATUS_ACTIVE.into(),
        created_at: "2026-11-01".into(),
        suspended_at: None,
        revoked_at: None,
    };
    assert_eq!(
        serde_json::to_string(&wire).unwrap(),
        r#"{"status":"active","createdAt":"2026-11-01"}"#,
    );
}

#[test]
fn client_status_preserves_absence_and_rejects_partial_or_null_records() {
    let absent: LegacyClientInstanceStatusClaims = serde_json::from_str("{}").unwrap();
    assert!(!absent.client_status.is_set());
    let valid = r#"{"client_status":{"exp":40,"status":{"status_list":{"idx":7,"uri":"https://status.example/list"}}}}"#;
    let wire: LegacyClientInstanceStatusClaims = serde_json::from_str(valid).unwrap();
    assert_eq!(serde_json::to_string(&wire).unwrap(), valid);
    for json in [
        r#"{"client_status":null}"#,
        r#"{"client_status":{}}"#,
        r#"{"client_status":{"exp":40,"status":null}}"#,
        r#"{"client_status":{"exp":40,"status":{}}}"#,
        r#"{"client_status":{"exp":40,"status":{"status_list":null}}}"#,
        r#"{"client_status":{"exp":40,"status":{"status_list":{"idx":7}}}}"#,
        r#"{"client_status":{"exp":40,"status":{"status_list":{"idx":-1,"uri":"https://status.example/list"}}}}"#,
    ] {
        assert!(serde_json::from_str::<LegacyClientInstanceStatusClaims>(json).is_err());
    }
}
