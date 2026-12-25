// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(missing_docs, clippy::unwrap_used)]
//! Numeric claim typing and JSON number normalization coverage.

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;
use std::collections::BTreeMap;

use reallyme_credential_claims::{
    claim_value_from_json_slice, validate_claim_payload, validate_claim_value, ClaimDecimal,
    ClaimDefinition, ClaimDisclosurePolicy, ClaimType, ClaimValue, ClaimsError,
    ClaimsInvalidReason, ClaimsRegistry, DisclosureMode, ENCODING_JCS_UTF8,
};

fn claim_definition(
    claim_id: &str,
    claim_type: ClaimType,
    allow_reveal: bool,
    predicates: Vec<DisclosureMode>,
) -> ClaimDefinition {
    ClaimDefinition {
        claim_id: claim_id.to_owned(),
        claim_type,
        encoding: ENCODING_JCS_UTF8.to_owned(),
        disclosure: ClaimDisclosurePolicy {
            allow_reveal,
            predicates,
        },
    }
}

fn age_registry() -> ClaimsRegistry {
    let mut claims = BTreeMap::new();
    claims.insert(
        "age".to_owned(),
        claim_definition("age", ClaimType::Integer, false, vec![DisclosureMode::Gte]),
    );
    claims.insert(
        "country".to_owned(),
        claim_definition("country", ClaimType::String, true, Vec::new()),
    );
    ClaimsRegistry {
        claimset_id: "eu.pid.v1".to_owned(),
        claims,
    }
}

#[test]
fn signed_integer_claims_accept_json_non_negative_integers() {
    let payload = claim_value_from_json_slice(br#"{"age":42,"country":"DE"}"#).unwrap();
    assert_eq!(validate_claim_payload(&age_registry(), &payload), Ok(()));

    for claim_type in [ClaimType::Integer, ClaimType::SignedInteger] {
        let definition = claim_definition("age", claim_type, true, Vec::new());
        assert_eq!(
            validate_claim_value(&definition, &ClaimValue::Unsigned(0)),
            Ok(())
        );
        assert_eq!(
            validate_claim_value(&definition, &ClaimValue::Unsigned(i64::MAX.unsigned_abs())),
            Ok(())
        );
        assert_eq!(
            ((validate_claim_value(&definition, &ClaimValue::Unsigned(u64::MAX)))
                .err()
                .map(IdentityReason::from)),
            Some(IdentityReason::from(ClaimsError::InvalidInput(
                ClaimsInvalidReason::ClaimValueTypeMismatch
            )))
        );
    }
}

#[test]
fn unsigned_integer_claims_accept_only_non_negative_signed_values() {
    let definition = claim_definition("age", ClaimType::UnsignedInteger, true, Vec::new());
    assert_eq!(
        validate_claim_value(&definition, &ClaimValue::Signed(0)),
        Ok(())
    );
    assert_eq!(
        ((validate_claim_value(&definition, &ClaimValue::Signed(-1)))
            .err()
            .map(IdentityReason::from)),
        Some(IdentityReason::from(ClaimsError::InvalidInput(
            ClaimsInvalidReason::ClaimValueTypeMismatch
        )))
    );
    assert_eq!(
        ((validate_claim_value(&definition, &ClaimValue::Signed(i64::MIN)))
            .err()
            .map(IdentityReason::from)),
        Some(IdentityReason::from(ClaimsError::InvalidInput(
            ClaimsInvalidReason::ClaimValueTypeMismatch
        )))
    );
}

#[test]
fn json_decimal_normalization_preserves_exact_values() {
    for (input, expected) in [
        ("98.75", "98.75"),
        ("1.5", "1.5"),
        ("1.50", "1.5"),
        ("1e2", "100"),
        ("100.0", "100"),
        ("-0.125", "-0.125"),
        ("1e-7", "0.0000001"),
        ("123456789012.345", "123456789012.345"),
    ] {
        assert_eq!(
            claim_value_from_json_slice(input.as_bytes()),
            Ok(ClaimValue::Decimal(ClaimDecimal::new(expected).unwrap())),
            "input {input}"
        );
    }
}

#[test]
fn json_decimal_normalization_rejects_non_exact_representations() {
    for input in [
        "0.30000000000000004",
        "1.0000000000000002",
        "18446744073709551616",
        "1e300",
        "-0.0",
    ] {
        assert_eq!(
            ((claim_value_from_json_slice(input.as_bytes()))
                .err()
                .map(IdentityReason::from)),
            Some(IdentityReason::from(ClaimsError::InvalidInput(
                ClaimsInvalidReason::InvalidDecimal
            ))),
            "input {input}"
        );
    }
}

#[test]
fn raw_numbers_never_cross_integer_limits_or_round_underflow_to_zero() {
    assert_eq!(
        claim_value_from_json_slice(b"18446744073709551615"),
        Ok(ClaimValue::Unsigned(u64::MAX))
    );
    assert_eq!(
        claim_value_from_json_slice(b"-9223372036854775808"),
        Ok(ClaimValue::Signed(i64::MIN))
    );
    for text in [
        "-9223372036854775809",
        "18446744073709551616",
        "-0",
        "1e-500",
        "1.00000000000000001",
    ] {
        assert_eq!(
            claim_value_from_json_slice(text.as_bytes()),
            Err(ClaimsError::InvalidInput(
                ClaimsInvalidReason::InvalidDecimal
            ))
        );
    }
}

#[test]
fn claim_limits_distinguish_arrays_objects_and_duplicate_decoded_keys() {
    let over = Err(ClaimsError::InvalidInput(
        ClaimsInvalidReason::ClaimValueLimitExceeded,
    ));
    let object = |count| {
        let fields = (0..count)
            .map(|i| format!(r#""k{i}":0"#))
            .collect::<Vec<_>>();
        format!("{{{}}}", fields.join(","))
    };
    assert!(claim_value_from_json_slice(object(512).as_bytes()).is_ok());
    assert_eq!(claim_value_from_json_slice(object(513).as_bytes()), over);
    assert!(claim_value_from_json_slice(format!("[{}0]", "0,".repeat(255)).as_bytes()).is_ok());
    assert_eq!(
        claim_value_from_json_slice(format!("[{}0]", "0,".repeat(256)).as_bytes()),
        over
    );
    assert_eq!(
        claim_value_from_json_slice(br#"{"p":{"k":1,"\u006b":2}}"#),
        Err(ClaimsError::InvalidInput(
            ClaimsInvalidReason::DuplicateClaimName
        ))
    );
}
