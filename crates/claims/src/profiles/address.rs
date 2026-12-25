// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{ClaimType, ClaimsRegistry};

use super::common::{claim, registry_from_catalog, reveal, BuiltInClaim, EQ, EQ_SET};

include!("generated/address_symbols_api.rs");

include!("generated/address_operations_api.rs");

fn eu_address_v1_impl() -> ClaimsRegistry {
    registry_from_catalog("eu.address.v1", EU_ADDRESS_CATALOG)
}

const EU_ADDRESS_CATALOG: &[BuiltInClaim] = &[
    reveal("resident_address/formatted", ClaimType::String),
    reveal("resident_address/street_address", ClaimType::String),
    reveal("resident_address/house_number", ClaimType::String),
    reveal("resident_address/locality", ClaimType::String),
    reveal("resident_address/region", ClaimType::String),
    reveal("resident_address/postal_code", ClaimType::String),
    claim("resident_address/country", ClaimType::String, true, EQ_SET),
    claim(
        "resident_address/country_subdivision",
        ClaimType::String,
        true,
        EQ_SET,
    ),
    reveal("resident_address/locator_designator", ClaimType::String),
    reveal("resident_address/locator_name", ClaimType::String),
    reveal("resident_address/po_box", ClaimType::String),
    reveal("resident_address/thoroughfare", ClaimType::String),
    reveal("resident_address/premise", ClaimType::String),
    reveal("resident_address/administrative_area", ClaimType::String),
    reveal("resident_address/post_name", ClaimType::String),
    claim("resident_country", ClaimType::String, true, EQ_SET),
    reveal("resident_state", ClaimType::String),
    reveal("resident_city", ClaimType::String),
    reveal("resident_postal_code", ClaimType::String),
    reveal("resident_street", ClaimType::String),
    reveal("resident_house_number", ClaimType::String),
    claim("email_address", ClaimType::String, false, EQ),
    claim("mobile_phone_number", ClaimType::String, false, EQ),
    reveal("issuing_authority", ClaimType::String),
    claim("issuing_country", ClaimType::String, true, EQ_SET),
    claim("issuing_jurisdiction", ClaimType::String, true, EQ_SET),
    reveal("issuance_date", ClaimType::Date),
    reveal("expiry_date", ClaimType::Date),
    claim("document_number", ClaimType::String, false, EQ),
    claim("location_status", ClaimType::String, false, EQ),
];
