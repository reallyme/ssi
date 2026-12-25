// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0
#![allow(missing_docs)]
#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic)]
//! Test coverage for this crate.

/// Verifier clock shared by generic SD-JWT verification tests.
const VERIFY_NOW_UNIX: u64 = 1_683_000_002;

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;

// These synthetic claims are already structured. Wire admission tests feed
// raw bytes to the decoder so duplicate names remain observable.
fn claim_fixture(value: serde_json::Value) -> JsonValue {
    serde_json::from_value(value).expect("valid disclosure fixture")
}

include!("sd_jwt_tests/section_01.rs");
include!("sd_jwt_tests/compatibility_tests.rs");
include!("sd_jwt_tests/issuance_path_tests.rs");
include!("sd_jwt_tests/section_02.rs");
include!("sd_jwt_tests/section_03.rs");
include!("sd_jwt_tests/section_04.rs");

#[path = "sd_jwt_tests/authenticated_disclosure_tests.rs"]
mod authenticated_disclosure_tests;
#[path = "sd_jwt_tests/disclosure_integrity_tests.rs"]
mod disclosure_integrity_tests;
#[path = "sd_jwt_tests/mixed_reconstruction_tests.rs"]
mod mixed_reconstruction_tests;
#[path = "sd_jwt_tests/provider_signing_tests.rs"]
mod provider_signing_tests;
