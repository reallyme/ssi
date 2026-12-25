// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{ClaimType, ClaimsRegistry};

use super::common::{
    claim, eaa_registry_from_catalog, reveal, BuiltInClaim, EQ, EQ_SET, NO_PREDICATES,
};

include!("generated/driving_license_symbols_api.rs");

include!("generated/driving_license_operations_api.rs");

fn eu_driving_license_v1_impl() -> ClaimsRegistry {
    eaa_registry_from_catalog("eu.driving_license.v1", EU_DRIVING_LICENSE_CATALOG)
}

const EU_DRIVING_LICENSE_CATALOG: &[BuiltInClaim] = &[
    reveal("family_name", ClaimType::String),
    reveal("given_name", ClaimType::String),
    claim("birth_date", ClaimType::Date, false, EQ),
    reveal("issue_date", ClaimType::Date),
    reveal("expiry_date", ClaimType::Date),
    claim("issuing_country", ClaimType::String, true, EQ_SET),
    reveal("issuing_authority", ClaimType::String),
    claim("document_number", ClaimType::String, false, EQ),
    claim("portrait", ClaimType::Bytes, false, NO_PREDICATES),
    claim("un_distinguishing_sign", ClaimType::String, true, EQ_SET),
    claim("driving_privileges", ClaimType::Array, false, NO_PREDICATES),
];
