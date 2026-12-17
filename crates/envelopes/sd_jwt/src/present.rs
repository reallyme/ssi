// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

mod configure_disclosure;
pub use configure_disclosure::{issue_sd_jwt_with_disclosure_configuration, issue_typed_sd_jwt};
mod resolve_disclosure_dependencies;
pub(crate) mod schedule_authenticated_disclosures_tests;
mod select_reconstruction_claim;
use crate::authenticated_disclosures::{
    AuthenticatedDisclosurePaths, ResolvedSdJwtPayload, SdJwtDisclosurePathComponent,
    TraversedPathStep,
};
use resolve_disclosure_dependencies::resolve_disclosure_dependencies;
use select_reconstruction_claim::{
    select_array_placeholder, select_disclosed_array_value, select_disclosed_object_claim,
    validate_hash_claim_placement, validate_object_member_placement,
};

#[cfg(kani)]
mod traversal_proof_tests;

include!("present/section_01.rs");
include!("present/transform_claims.rs");
include!("present/section_02.rs");
