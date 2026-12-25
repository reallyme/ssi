// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{ClaimType, ClaimsRegistry};

use super::common::{claim, eaa_registry_from_catalog, reveal, BuiltInClaim, EQ, EQ_SET};

include!("generated/diploma_symbols_api.rs");

include!("generated/diploma_operations_api.rs");

fn eu_diploma_v1_impl() -> ClaimsRegistry {
    eaa_registry_from_catalog("eu.diploma.v1", EU_DIPLOMA_CATALOG)
}

const EU_DIPLOMA_CATALOG: &[BuiltInClaim] = &[
    reveal("learner_family_name", ClaimType::String),
    reveal("learner_given_name", ClaimType::String),
    claim("learner_birth_date", ClaimType::Date, false, EQ),
    reveal("credential_title", ClaimType::String),
    reveal("awarding_body", ClaimType::String),
    reveal("learning_achievement_title", ClaimType::String),
    claim("qualification_level", ClaimType::String, true, EQ_SET),
    claim("field_of_study", ClaimType::String, true, EQ_SET),
    reveal("awarded_date", ClaimType::Date),
    reveal("valid_from", ClaimType::Date),
];
