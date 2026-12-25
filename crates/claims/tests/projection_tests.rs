// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Tests for bounded projection of typed claim values.
#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use reallyme_credential_claims::{
    claim_value_from_json_slice, map_claim_values, map_claims_json, parse_claim_path,
    redact_claim_values, validate_claim_payload, ClaimDate, ClaimDateTime, ClaimDecimal,
    ClaimDefinition, ClaimDisclosurePolicy, ClaimMapping, ClaimType, ClaimValue, ClaimsError,
    ClaimsInvalidReason, ClaimsRegistry, ENCODING_JCS_UTF8, MAX_CLAIM_ARRAY_ITEMS,
    MAX_CLAIM_BYTES_VALUE_BYTES, MAX_CLAIM_OBJECT_PROPERTIES, MAX_CLAIM_VALUE_DEPTH,
};

const DECIMAL: &str = "12345678901234567890.1234567890123456789";
const DATE_TIME: &str = "2025-02-03T04:05:06+02:00";
const LIMIT_EXCEEDED: ClaimsError =
    ClaimsError::InvalidInput(ClaimsInvalidReason::ClaimValueLimitExceeded);

fn object<const N: usize>(claims: [(&str, ClaimValue); N]) -> ClaimValue {
    ClaimValue::Object(BTreeMap::from(claims.map(|(id, value)| (id.into(), value))))
}

fn amount() -> ClaimValue {
    ClaimValue::Decimal(ClaimDecimal::new(DECIMAL).expect("exact decimal"))
}

fn mapping(source: &str, target: &str) -> ClaimMapping {
    ClaimMapping {
        source_path: source.into(),
        target_path: target.into(),
    }
}

#[test]
fn typed_mapping_preserves_exact_decimal_through_registry_validation() {
    let source = object([
        ("balance", amount()),
        ("omitted", ClaimValue::Boolean(true)),
    ]);
    let mapped = map_claim_values(&source, &[mapping("/claims/balance", "/claims/amount")])
        .expect("project decimal");

    assert_eq!(mapped, object([("amount", amount())]));
    assert_eq!(
        source,
        object([
            ("balance", amount()),
            ("omitted", ClaimValue::Boolean(true))
        ])
    );
    let registry = ClaimsRegistry {
        claimset_id: "example.decimal.v1".into(),
        claims: BTreeMap::from([(
            "amount".into(),
            ClaimDefinition {
                claim_id: "amount".into(),
                claim_type: ClaimType::Decimal,
                encoding: ENCODING_JCS_UTF8.into(),
                disclosure: ClaimDisclosurePolicy {
                    allow_reveal: false,
                    predicates: Vec::new(),
                },
            },
        )]),
    };
    validate_claim_payload(&registry, &mapped).expect("retain the registry's decimal type");
}

#[test]
fn typed_redaction_preserves_untouched_values_and_array_positions() {
    let account = || {
        object([
            ("amount", amount()),
            ("bytes", ClaimValue::Bytes(vec![1, 2, 3])),
            (
                "date",
                ClaimValue::Date(ClaimDate::new("2025-02-03").expect("date")),
            ),
            (
                "timestamp",
                ClaimValue::DateTime(ClaimDateTime::new(DATE_TIME).expect("date-time")),
            ),
        ])
    };
    let source = object([
        ("account", account()),
        (
            "values",
            ClaimValue::Array(vec![ClaimValue::Signed(5), ClaimValue::Unsigned(5)]),
        ),
    ]);

    let redacted =
        redact_claim_values(&source, &["/claims/values/0".into()]).expect("redact indexed value");
    assert_eq!(
        redacted,
        object([
            ("account", account()),
            (
                "values",
                ClaimValue::Array(vec![ClaimValue::Null, ClaimValue::Unsigned(5)])
            ),
        ])
    );
    let original = parse_claim_path("/claims/values/0").expect("canonical path");
    assert_eq!(
        source.resolve_path(&original),
        Ok(Some(&ClaimValue::Signed(5)))
    );
}

#[test]
fn projection_rejects_amplification_and_oversized_typed_inputs() {
    let large = object([(
        "bytes",
        ClaimValue::Bytes(vec![0; MAX_CLAIM_BYTES_VALUE_BYTES]),
    )]);
    let repeated: Vec<_> = (0..257)
        .map(|i| mapping("/claims/bytes", &format!("/claims/bytes_{i}")))
        .collect();
    assert_eq!(map_claim_values(&large, &repeated), Err(LIMIT_EXCEEDED));

    let source = object([("flag", ClaimValue::Boolean(true))]);
    let sparse: Vec<_> = (0..65)
        .map(|i| {
            mapping(
                "/claims/flag",
                &format!("/claims/array_{i}/{}", MAX_CLAIM_ARRAY_ITEMS - 1),
            )
        })
        .collect();
    assert_eq!(map_claim_values(&source, &sparse), Err(LIMIT_EXCEEDED));

    let too_many: Vec<_> = (0..=MAX_CLAIM_OBJECT_PROPERTIES)
        .map(|i| mapping("/claims/flag", &format!("/claims/flag_{i}")))
        .collect();
    assert_eq!(map_claim_values(&source, &too_many), Err(LIMIT_EXCEEDED));

    let nested = object([("object", object([("value", ClaimValue::Null)]))]);
    let target = format!("/claims{}", "/child".repeat(MAX_CLAIM_VALUE_DEPTH));
    assert_eq!(
        map_claim_values(&nested, &[mapping("/claims/object", &target)]),
        Err(LIMIT_EXCEEDED)
    );

    let oversized = object([(
        "bytes",
        ClaimValue::Bytes(vec![0; MAX_CLAIM_BYTES_VALUE_BYTES + 1]),
    )]);
    assert_eq!(
        redact_claim_values(&oversized, &["/claims/bytes".into()]),
        Err(LIMIT_EXCEEDED)
    );
}

#[test]
fn projection_handles_nested_array_and_numeric_object_selectors() -> Result<(), ClaimsError> {
    let source =
        claim_value_from_json_slice(br#"{"rows":[{"codes":{"18":true},"name":"Example"}]}"#)?;
    let mapped = map_claim_values(
        &source,
        &[mapping(
            "/claims/rows/0/codes/~218",
            "/claims/result/1/flag",
        )],
    )?;
    let expected = claim_value_from_json_slice(br#"{"result":[null,{"flag":true}]}"#)?;
    assert_eq!(mapped, expected);

    let redacted = redact_claim_values(&source, &["/claims/rows/0/codes".into()])?;
    let expected = claim_value_from_json_slice(br#"{"rows":[{"codes":null,"name":"Example"}]}"#)?;
    assert_eq!(redacted, expected);
    assert_eq!(
        source.resolve_path(&parse_claim_path("/claims/rows/0/codes/~218")?)?,
        Some(&ClaimValue::Boolean(true))
    );
    Ok(())
}

#[test]
fn typed_projection_rejects_missing_invalid_and_conflicting_paths() -> Result<(), ClaimsError> {
    let source = claim_value_from_json_slice(br#"{"parent":{"value":true}}"#)?;
    assert_eq!(
        map_claim_values(&source, &[mapping("/claims/missing", "/claims/value")]),
        Err(ClaimsError::UnknownClaim)
    );
    assert_eq!(
        redact_claim_values(&source, &["/claims/missing".into()]),
        Err(ClaimsError::UnknownClaim)
    );
    assert_eq!(
        redact_claim_values(&source, &["/claims/parent/0".into()]),
        Err(ClaimsError::InvalidInput(
            ClaimsInvalidReason::InvalidClaimPath
        ))
    );

    let parent = || mapping("/claims/parent", "/claims/result");
    let child = || mapping("/claims/parent/value", "/claims/result/child");
    for mappings in [[parent(), child()], [child(), parent()]] {
        assert_eq!(
            map_claim_values(&source, &mappings),
            Err(ClaimsError::InvalidInput(
                ClaimsInvalidReason::ParentChildClaimPathConflict
            ))
        );
    }
    assert_eq!(
        map_claim_values(&source, &[child(), child()]),
        Err(ClaimsError::InvalidInput(
            ClaimsInvalidReason::DuplicateClaimPath
        ))
    );
    Ok(())
}

#[test]
fn legacy_json_mapping_keeps_earlier_target_overlay_behavior() -> Result<(), ClaimsError> {
    let source = br#"{"parent":{"value":true}}"#;
    let mappings = [
        mapping("/claims/parent", "/claims/result"),
        mapping("/claims/parent/value", "/claims/result/child"),
    ];
    assert_eq!(
        map_claims_json(source, &mappings)?.claims,
        claim_value_from_json_slice(br#"{"result":{"value":true,"child":true}}"#)?
    );
    Ok(())
}
