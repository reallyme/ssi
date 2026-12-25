// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{ClaimType, ClaimsRegistry};

use super::common::{claim, registry_from_catalog, reveal, BuiltInClaim, EQ, EQ_SET};

include!("generated/tax_symbols_api.rs");

include!("generated/tax_operations_api.rs");

fn eu_tax_v1_impl() -> ClaimsRegistry {
    registry_from_catalog("eu.tax.v1", EU_TAX_CATALOG)
}

const EU_TAX_CATALOG: &[BuiltInClaim] = &[
    claim("tax_identifier", ClaimType::String, false, EQ),
    claim("tax_reference_number", ClaimType::String, false, EQ),
    claim("vat_registration_number", ClaimType::String, false, EQ),
    claim("tax_residence_country", ClaimType::String, true, EQ_SET),
    claim(
        "tax_residence_jurisdiction",
        ClaimType::String,
        true,
        EQ_SET,
    ),
    claim("tax_year", ClaimType::UnsignedInteger, true, EQ),
    reveal("valid_from", ClaimType::Date),
    reveal("valid_until", ClaimType::Date),
    reveal("issuing_authority", ClaimType::String),
    claim("issuing_country", ClaimType::String, true, EQ_SET),
    reveal("expiry_date", ClaimType::Date),
    claim("document_number", ClaimType::String, false, EQ),
    claim("location_status", ClaimType::String, false, EQ),
];
