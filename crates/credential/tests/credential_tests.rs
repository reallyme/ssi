// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(missing_docs, clippy::indexing_slicing, clippy::unwrap_used)]
//! Test coverage for this crate.

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;

include!("credential_tests/section_01.rs");
include!("credential_tests/status_signer_order_tests.rs");
include!("credential_tests/section_02.rs");
