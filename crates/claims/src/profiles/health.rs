// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{ClaimType, ClaimsRegistry};

use super::common::{claim, eaa_registry_from_catalog, reveal, BuiltInClaim, EQ, EQ_SET};

include!("generated/health_symbols_api.rs");

include!("generated/health_operations_api.rs");

fn eu_health_v1_impl() -> ClaimsRegistry {
    eaa_registry_from_catalog("eu.health.v1", EU_HEALTH_CATALOG)
}

const EU_HEALTH_CATALOG: &[BuiltInClaim] = &[
    reveal("family_name", ClaimType::String),
    reveal("given_name", ClaimType::String),
    claim(
        "personal_identification_number",
        ClaimType::String,
        false,
        EQ,
    ),
    claim("birth_date", ClaimType::Date, false, EQ),
    reveal("expiry_date", ClaimType::Date),
    claim("issuing_country", ClaimType::String, true, EQ_SET),
    claim("competent_institution_id", ClaimType::String, false, EQ),
    reveal("competent_institution_acronym", ClaimType::String),
    claim("card_number", ClaimType::String, false, EQ),
];
