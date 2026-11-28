// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! JSON compatibility for public revocation settings and cache metadata.

use reallyme_revocation::{
    CompositeRevocationPolicy, OcspPolicy, RevocationEvidenceMeta, RevocationSource, SoftFailMode,
};

#[test]
fn revocation_policy_keeps_legacy_json_bytes() -> Result<(), serde_json::Error> {
    let ocsp = OcspPolicy {
        require_next_update: true,
        max_age_secs: None,
        allowed_skew_secs: 0,
    };
    let ocsp_json = r#"{"require_next_update":true,"allowed_skew_secs":0}"#;
    assert_eq!(serde_json::to_string(&ocsp)?, ocsp_json);
    assert_eq!(serde_json::from_str::<OcspPolicy>(ocsp_json)?, ocsp);

    let policy = CompositeRevocationPolicy {
        prefer_ocsp: true,
        prefer_crl: false,
        prefer_statuslist: true,
        soft_fail: SoftFailMode::FallbackOnUnavailable,
        now_unix: u64::MAX,
        ocsp,
    };
    let json = concat!(
        r#"{"prefer_ocsp":true,"prefer_crl":false,"prefer_statuslist":true,"#,
        r#""soft_fail":"FallbackOnUnavailable","now_unix":18446744073709551615,"#,
        r#""ocsp":{"require_next_update":true,"allowed_skew_secs":0}}"#,
    );
    assert_eq!(serde_json::to_string(&policy)?, json);
    assert_eq!(
        serde_json::from_str::<CompositeRevocationPolicy>(json)?,
        policy
    );
    let tagged = json.replace(
        r#""FallbackOnUnavailable""#,
        r#"{"FallbackOnUnavailable":null}"#,
    );
    assert_eq!(
        serde_json::from_str::<CompositeRevocationPolicy>(&tagged)?,
        policy
    );
    Ok(())
}

#[test]
fn revocation_metadata_keeps_expiry_presence_and_exact_integers() -> Result<(), serde_json::Error> {
    let mut meta = RevocationEvidenceMeta {
        fetched_at_unix: 17,
        expires_at_unix: None,
        source: RevocationSource::StatusList,
    };
    let absent = r#"{"fetched_at_unix":17,"source":"StatusList"}"#;
    assert_eq!(serde_json::to_string(&meta)?, absent);
    assert_eq!(
        serde_json::from_str::<RevocationEvidenceMeta>(absent)?,
        meta
    );
    assert_eq!(
        serde_json::from_str::<RevocationEvidenceMeta>(
            r#"{"fetched_at_unix":17,"expires_at_unix":null,"source":"StatusList"}"#,
        )?,
        meta
    );
    meta.expires_at_unix = Some(u64::MAX);
    let present =
        r#"{"fetched_at_unix":17,"expires_at_unix":18446744073709551615,"source":"StatusList"}"#;
    assert_eq!(serde_json::to_string(&meta)?, present);
    assert_eq!(
        serde_json::from_str::<RevocationEvidenceMeta>(present)?,
        meta
    );
    Ok(())
}

#[test]
fn invalid_revocation_settings_fail_closed() {
    for input in [
        r#"{"fetched_at_unix":17,"source":"untrusted-value"}"#,
        r#"{"fetched_at_unix":17,"source":null}"#,
        r#"{"fetched_at_unix":17,"source":1}"#,
        r#"{"fetched_at_unix":17,"source":"Ocsp","source":"Crl"}"#,
        r#"{"fetched_at_unix":17,"expires_at_unix":-1,"source":"Ocsp"}"#,
    ] {
        assert!(matches!(
            serde_json::from_str::<RevocationEvidenceMeta>(input),
            Err(error) if !error.to_string().contains("untrusted-value")
        ));
    }
    for input in [
        r#"{"prefer_ocsp":true,"prefer_crl":false,"prefer_statuslist":true,"soft_fail":"Strict","now_unix":1,"ocsp":null}"#,
        r#"{"prefer_ocsp":true,"prefer_crl":false,"prefer_statuslist":true,"soft_fail":"Strict","now_unix":1}"#,
        r#"{"prefer_ocsp":true,"prefer_crl":false,"prefer_statuslist":true,"soft_fail":1,"now_unix":1,"ocsp":{"require_next_update":true,"allowed_skew_secs":0}}"#,
        r#"{"prefer_ocsp":true,"prefer_crl":false,"prefer_statuslist":true,"soft_fail":"untrusted-value","now_unix":1,"ocsp":{"require_next_update":true,"allowed_skew_secs":0}}"#,
    ] {
        assert!(matches!(
            serde_json::from_str::<CompositeRevocationPolicy>(input),
            Err(error) if !error.to_string().contains("untrusted-value")
        ));
    }
}

#[test]
fn malformed_revocation_records_do_not_echo_untrusted_text() {
    let input = r#"{"fetched_at_unix":"untrusted-private-value","source":"Ocsp"}"#;
    assert!(
        matches!(serde_json::from_str::<RevocationEvidenceMeta>(input), Err(error)
        if !error.to_string().contains("untrusted-private-value"))
    );
}
