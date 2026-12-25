// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{ClaimType, ClaimsRegistry};

use super::common::{eaa_registry_from_catalog, reveal, BuiltInClaim};

include!("generated/eaa_symbols_api.rs");

include!("generated/eaa_operations_api.rs");

fn eu_eaa_v1_impl() -> ClaimsRegistry {
    eaa_registry_from_catalog("eu.eaa.v1", EU_EAA_CATALOG)
}

const EU_EAA_CATALOG: &[BuiltInClaim] = &[
    reveal("subject_identifier", ClaimType::String),
    reveal("subject_family_name", ClaimType::String),
    reveal("subject_given_name", ClaimType::String),
    reveal("subject_birth_date", ClaimType::Date),
];
