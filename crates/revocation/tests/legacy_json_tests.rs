// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! JSON compatibility for public revocation settings and cache metadata.

use reallyme_revocation::{
    CompositeRevocationPolicy, OcspPolicy, RevocationEvidenceMeta, RevocationRecordError,
    RevocationSource, SoftFailMode,
};
use reallyme_ssi_proto::generated::legacy_revocation::{
    LegacyCompositeRevocationPolicy, LegacyOcspPolicy, LegacyRevocationEvidenceMeta,
};

#[test]
fn revocation_policy_keeps_legacy_json_bytes() -> Result<(), RevocationRecordError> {
    let ocsp = OcspPolicy {
        require_next_update: true,
        max_age_secs: None,
        allowed_skew_secs: 0,
    };
    let ocsp_json = r#"{"require_next_update":true,"allowed_skew_secs":0}"#;
    assert_eq!(
        serde_json::to_string(&LegacyOcspPolicy::from(&ocsp))
            .map_err(|_| RevocationRecordError::InvalidRecord)?,
        ocsp_json
    );
    assert_eq!(OcspPolicy::try_from(ocsp_json)?, ocsp);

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
    assert_eq!(
        serde_json::to_string(&LegacyCompositeRevocationPolicy::try_from(&policy)?)
            .map_err(|_| RevocationRecordError::InvalidRecord)?,
        json
    );
    assert_eq!(CompositeRevocationPolicy::try_from(json)?, policy);
    let tagged = json.replace(
        r#""FallbackOnUnavailable""#,
        r#"{"FallbackOnUnavailable":null}"#,
    );
    assert_eq!(
        CompositeRevocationPolicy::try_from(tagged.as_str())?,
        policy
    );
    Ok(())
}

#[test]
fn revocation_metadata_keeps_expiry_presence_and_exact_integers(
) -> Result<(), RevocationRecordError> {
    let mut meta = RevocationEvidenceMeta {
        fetched_at_unix: 17,
        expires_at_unix: None,
        source: RevocationSource::StatusList,
    };
    let absent = r#"{"fetched_at_unix":17,"source":"StatusList"}"#;
    assert_eq!(
        serde_json::to_string(&LegacyRevocationEvidenceMeta::try_from(&meta)?)
            .map_err(|_| RevocationRecordError::InvalidRecord)?,
        absent
    );
    assert_eq!(RevocationEvidenceMeta::try_from(absent)?, meta);
    assert_eq!(
        RevocationEvidenceMeta::try_from(
            r#"{"fetched_at_unix":17,"expires_at_unix":null,"source":"StatusList"}"#,
        )?,
        meta
    );
    meta.expires_at_unix = Some(u64::MAX);
    let present =
        r#"{"fetched_at_unix":17,"expires_at_unix":18446744073709551615,"source":"StatusList"}"#;
    assert_eq!(
        serde_json::to_string(&LegacyRevocationEvidenceMeta::try_from(&meta)?)
            .map_err(|_| RevocationRecordError::InvalidRecord)?,
        present
    );
    assert_eq!(RevocationEvidenceMeta::try_from(present)?, meta);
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
            RevocationEvidenceMeta::try_from(input),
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
            CompositeRevocationPolicy::try_from(input),
            Err(error) if !error.to_string().contains("untrusted-value")
        ));
    }
}

#[test]
fn malformed_revocation_records_do_not_echo_untrusted_text() {
    let input = r#"{"fetched_at_unix":"untrusted-private-value","source":"Ocsp"}"#;
    assert!(matches!(RevocationEvidenceMeta::try_from(input), Err(error)
        if !error.to_string().contains("untrusted-private-value")));
}
