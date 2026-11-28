// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(missing_docs)]

use reallyme_credential_claims::{
    ClaimDate, ClaimDateTime, ClaimDecimal, ClaimsError, ClaimsInvalidReason,
};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;

#[test]
fn property_claim_dates_and_decimals_reject_invalid_boundaries() {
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

    for value in ["1900-02-29", "2026-02-29", "2026-13-01", "2026-00-01"] {
        assert_eq!(
            ((ClaimDate::new(value)).err().map(IdentityReason::from)),
            Some(IdentityReason::from(ClaimsError::InvalidInput(
                ClaimsInvalidReason::InvalidDate
            )))
        );
    }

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

#[test]
#[allow(clippy::expect_used)]
fn mixed_claim_paths_resolve_without_aliasing_at_every_supported_depth() {
    use std::collections::BTreeMap;

    use reallyme_credential_claims::{ClaimPath, ClaimValue, MAX_CLAIM_PATH_DEPTH};

    for depth in 2..=MAX_CLAIM_PATH_DEPTH {
        let mut value = ClaimValue::Unsigned(17);
        let mut segments = Vec::with_capacity(depth);
        for level in (0..depth).rev() {
            let (nested, segment) = match level % 4 {
                0 => (
                    ClaimValue::Object(BTreeMap::from([("a/b".to_owned(), value)])),
                    "a~1b",
                ),
                1 => (ClaimValue::Array(vec![value]), "0"),
                2 => (
                    ClaimValue::Object(BTreeMap::from([("0".to_owned(), value)])),
                    "~20",
                ),
                _ => (
                    ClaimValue::Object(BTreeMap::from([("~".to_owned(), value)])),
                    "~0",
                ),
            };
            value = nested;
            segments.push(segment);
        }
        segments.reverse();
        let canonical = format!("/claims/{}", segments.join("/"));
        let path = ClaimPath::parse(&canonical).expect("parse canonical mixed path");
        assert_eq!(
            path.claim_id().as_deref(),
            canonical.strip_prefix("/claims/")
        );
        assert_eq!(
            value.resolve_path(&path),
            Ok(Some(&ClaimValue::Unsigned(17)))
        );

        let first_index = segments.get_mut(1).expect("first array selector");
        *first_index = "~20";
        let field = ClaimPath::parse(&format!("/claims/{}", segments.join("/")))
            .expect("parse unrelated numeric object path");
        assert_eq!(value.resolve_path(&field), Ok(None));
    }
}
