// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#[test]
fn property_claim_paths_roundtrip_generated_segments() {
    let field_segments = [
        "alpha",
        "street/name",
        "tilde~field",
        "field.with.dot",
        "under_score",
        "hyphen-field",
    ];
    let index_segments = [0u32, 1, 42, 255];

    for first in field_segments {
        let first_encoded = reallyme_credential_claims::escape_field_segment(first).unwrap();
        let path = claim_path(first_encoded.as_str()).unwrap();
        let parsed = parse_claim_path(path.as_str()).unwrap();
        assert_eq!(parsed.claim_id().as_deref(), Some(first_encoded.as_str()));

        for second in field_segments {
            let second_encoded = reallyme_credential_claims::escape_field_segment(second).unwrap();
            let claim_id = format!("{first_encoded}/{second_encoded}");
            let path = claim_path(claim_id.as_str()).unwrap();
            let parsed = parse_claim_path(path.as_str()).unwrap();
            assert_eq!(parsed.claim_id().as_deref(), Some(claim_id.as_str()));
        }

        for index in index_segments {
            let claim_id = format!("{first_encoded}/{index}/alpha");
            let path = claim_path(claim_id.as_str()).unwrap();
            let parsed = parse_claim_path(path.as_str()).unwrap();
            assert_eq!(parsed.claim_id().as_deref(), Some(claim_id.as_str()));
        }
    }
}

#[test]
fn property_claim_paths_reject_generated_ambiguous_segments() {
    let oversized_segment = "a".repeat(MAX_CLAIM_PATH_SEGMENT_BYTES + 1);
    for claim_id in [
        "",
        "*",
        ".",
        "..",
        "0",
        "01",
        "123",
        "alpha/",
        "alpha//beta",
        "alpha/*",
        "alpha/01",
        "alpha/bad~2escape",
        "alpha/control\u{001f}",
        oversized_segment.as_str(),
    ] {
        assert_eq!(claim_path(claim_id), None);
    }

    let mut deep_claim_id = String::from("root");
    for _ in 0..MAX_CLAIM_PATH_DEPTH {
        deep_claim_id.push_str("/child");
    }
    assert_eq!(claim_path(deep_claim_id.as_str()), None);
}

#[test]
fn property_json_normalization_rejects_generated_duplicate_and_confusable_names() {
    for name in ["age", "address", "street_name", "field.with.dot"] {
        let payload = format!(r#"{{"{name}":1,"{name}":2}}"#);
        assert_eq!(
            ((claim_value_from_json_slice(payload.as_bytes()))
                .err()
                .map(IdentityReason::from)),
            Some(IdentityReason::from(ClaimsError::InvalidInput(
                ClaimsInvalidReason::DuplicateClaimName
            )))
        );

        let nested = format!(r#"{{"holder":{{"{name}":1,"{name}":2}}}}"#);
        assert_eq!(
            ((claim_value_from_json_slice(nested.as_bytes()))
                .err()
                .map(IdentityReason::from)),
            Some(IdentityReason::from(ClaimsError::InvalidInput(
                ClaimsInvalidReason::DuplicateClaimName
            )))
        );
    }

    for payload in [
        "{\"nаme\":\"Alex\"}",
        "{\"holder\":{\"аge\":42}}",
        "{\"emoji_😀\":true}",
    ] {
        assert_eq!(
            ((claim_value_from_json_slice(payload.as_bytes()))
                .err()
                .map(IdentityReason::from)),
            Some(IdentityReason::from(ClaimsError::InvalidInput(
                ClaimsInvalidReason::ConfusableClaimName
            )))
        );
    }
}

#[test]
fn property_claim_dates_and_decimals_enforce_canonical_boundaries() {
    for value in ["0", "1", "-1", "0.1", "-0.1", "123456789.987654321"] {
        assert!(ClaimDecimal::new(value).is_ok());
    }

    for value in [
        "", "-", ".1", "1.", "01", "-0", "1.10", "1.0", "1e9", "NaN", "Infinity",
    ] {
        assert_eq!(
            ((ClaimDecimal::new(value)).err().map(IdentityReason::from)),
            Some(IdentityReason::from(ClaimsError::InvalidInput(
                ClaimsInvalidReason::InvalidDecimal
            )))
        );
    }

    for value in ["1904-02-29", "2000-02-29", "2026-07-13"] {
        assert!(ClaimDate::new(value).is_ok());
    }

    for value in ["1900-02-29", "2026-02-29", "2026-13-01", "2026-00-01"] {
        assert_eq!(
            ((ClaimDate::new(value)).err().map(IdentityReason::from)),
            Some(IdentityReason::from(ClaimsError::InvalidInput(
                ClaimsInvalidReason::InvalidDate
            )))
        );
    }

    for value in [
        "2026-07-13T10:15:30Z",
        "2026-07-13T11:15:30+01:00",
        "2026-07-13T10:15:30.123Z",
    ] {
        assert!(ClaimDateTime::new(value).is_ok());
    }

    let offset = "2026-07-13T11:15:30+01:00";
    assert_eq!(ClaimDateTime::new(offset).unwrap().as_str(), offset);

    for value in [
        "2026-07-13",
        "2026-07-13T10:15:30",
        "2026-07-13T25:15:30Z",
        "2026-02-29T10:15:30Z",
    ] {
        assert_eq!(
            ((ClaimDateTime::new(value)).err().map(IdentityReason::from)),
            Some(IdentityReason::from(ClaimsError::InvalidInput(
                ClaimsInvalidReason::InvalidDateTime
            )))
        );
    }
}
