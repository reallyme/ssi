// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{ClaimType, ClaimsRegistry};

use super::common::{claim, eaa_registry_from_catalog, reveal, BuiltInClaim, EQ, EQ_SET};

include!("generated/professional_license_symbols_api.rs");

include!("generated/professional_license_operations_api.rs");

fn eu_professional_license_v1_impl() -> ClaimsRegistry {
    eaa_registry_from_catalog(
        "eu.professional_license.v1",
        EU_PROFESSIONAL_LICENSE_CATALOG,
    )
}

const EU_PROFESSIONAL_LICENSE_CATALOG: &[BuiltInClaim] = &[
    reveal("holder_family_name", ClaimType::String),
    reveal("holder_given_name", ClaimType::String),
    claim("holder_birth_date", ClaimType::Date, false, EQ),
    reveal("profession", ClaimType::String),
    reveal("professional_title", ClaimType::String),
    claim("license_number", ClaimType::String, false, EQ),
    reveal("competent_authority", ClaimType::String),
    claim("registration_number", ClaimType::String, false, EQ),
    claim("practice_jurisdiction", ClaimType::String, true, EQ_SET),
    reveal("practice_scope", ClaimType::String),
    claim("professional_status", ClaimType::String, true, EQ_SET),
    reveal("valid_from", ClaimType::Date),
];
