// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(
    missing_docs,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::unwrap_used
)]
//! Test coverage for this crate.

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;

include!("mdoc_tests/section_01.rs");
include!("mdoc_tests/validate_device_key_authorizations.rs");
include!("mdoc_tests/section_02.rs");
include!("mdoc_tests/issuance_value_limits.rs");
include!("mdoc_tests/iso23220_relationship.rs");
include!("mdoc_tests/validate_issuance_limits.rs");
include!("mdoc_tests/section_03.rs");
include!("mdoc_tests/section_04.rs");
include!("mdoc_tests/section_05.rs");
include!("mdoc_tests/section_06.rs");
include!("mdoc_tests/select_issuer_elements.rs");
include!("mdoc_tests/section_07.rs");
include!("mdoc_tests/section_08.rs");
