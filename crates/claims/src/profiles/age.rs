// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{ClaimType, ClaimsRegistry};

use super::common::{claim, registry_from_catalog, BuiltInClaim, AGE_RANGE, EQ, ORDERED_RANGE};

include!("generated/age_symbols_api.rs");

include!("generated/age_operations_api.rs");

fn eu_age_v1_impl() -> ClaimsRegistry {
    registry_from_catalog("eu.age.v1", EU_AGE_CATALOG)
}

const EU_AGE_CATALOG: &[BuiltInClaim] = &[
    claim("age", ClaimType::UnsignedInteger, false, AGE_RANGE),
    claim("age_in_years", ClaimType::UnsignedInteger, false, AGE_RANGE),
    claim(
        "age_birth_year",
        ClaimType::UnsignedInteger,
        false,
        ORDERED_RANGE,
    ),
    claim("birth_date", ClaimType::Date, false, ORDERED_RANGE),
    claim("age_over_12", ClaimType::Boolean, false, EQ),
    claim("age_over_13", ClaimType::Boolean, false, EQ),
    claim("age_over_14", ClaimType::Boolean, false, EQ),
    claim("age_over_16", ClaimType::Boolean, false, EQ),
    claim("age_over_18", ClaimType::Boolean, false, EQ),
    claim("age_over_21", ClaimType::Boolean, false, EQ),
];
