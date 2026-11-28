// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;
use std::collections::BTreeMap;

use crate::{ClaimDate, ClaimDateTime, ClaimDecimal, ClaimValue, ClaimsError, ClaimsInvalidReason};

use super::encode;

#[test]
fn preserves_legacy_scalar_preimages() -> Result<(), ClaimsError> {
    let cases = [
        (ClaimValue::Null, r#"{"t":"null","v":null}"#),
        (ClaimValue::Boolean(false), r#"{"t":"boolean","v":false}"#),
        (
            ClaimValue::String("x\n\"\\é".to_owned()),
            r#"{"t":"string","v":"x\n\"\\é"}"#,
        ),
        (
            ClaimValue::Signed(i64::MIN),
            r#"{"t":"signed","v":-9223372036854775808}"#,
        ),
        (
            ClaimValue::Unsigned(u64::MAX),
            r#"{"t":"unsigned","v":18446744073709551615}"#,
        ),
        (
            ClaimValue::Decimal(ClaimDecimal::new("1.25")?),
            r#"{"t":"decimal","v":"1.25"}"#,
        ),
        (
            ClaimValue::Bytes(vec![251, 255]),
            r#"{"t":"bytes","v":"-_8"}"#,
        ),
        (
            ClaimValue::Date(ClaimDate::new("2000-02-29")?),
            r#"{"t":"date","v":"2000-02-29"}"#,
        ),
        (
            ClaimValue::DateTime(ClaimDateTime::new("2026-11-16T05:00:00+01:00")?),
            r#"{"t":"date-time","v":"2026-11-16T05:00:00+01:00"}"#,
        ),
        (ClaimValue::Array(Vec::new()), r#"{"t":"array","v":[]}"#),
        (
            ClaimValue::Object(BTreeMap::new()),
            r#"{"t":"object","v":{}}"#,
        ),
    ];

    for (value, expected) in cases {
        assert_eq!(
            encode(&value, expected.len())?.as_slice(),
            expected.as_bytes()
        );
    }
    Ok(())
}

#[test]
fn preserves_recursive_member_order_and_exact_size_limit() -> Result<(), ClaimsError> {
    let value = ClaimValue::Object(BTreeMap::from([
        ("z\"".to_owned(), ClaimValue::Boolean(true)),
        (
            "a".to_owned(),
            ClaimValue::Array(vec![ClaimValue::Null, ClaimValue::Unsigned(0)]),
        ),
    ]));
    let expected = r#"{"t":"object","v":{"a":{"t":"array","v":[{"t":"null","v":null},{"t":"unsigned","v":0}]},"z\"":{"t":"boolean","v":true}}}"#;
    assert_eq!(
        encode(&value, expected.len())?.as_slice(),
        expected.as_bytes()
    );
    let below_exact = expected.len().saturating_sub(1);
    assert!(
        ((encode(&value, below_exact))
            .err()
            .map(IdentityReason::from)
            == Some(IdentityReason::from(ClaimsError::InvalidInput(
                ClaimsInvalidReason::ClaimValueLimitExceeded
            ))))
    );
    Ok(())
}
