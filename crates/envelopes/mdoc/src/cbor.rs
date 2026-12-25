// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

mod encode_bounded;
#[cfg(feature = "mdoc-crypto")]
#[path = "cbor/mso.rs"]
mod mso;
#[cfg(feature = "mdoc-crypto")]
mod mso_status;
mod project_encoding;
#[cfg(feature = "mdoc-crypto")]
mod project_mso_fields;
mod project_received;
mod scan_cbor_limits;
mod validate_tree_input;
pub(crate) use scan_cbor_limits::scan_cbor_limits as scan_received_limits;

// Only negative tests may encode malformed CBOR without Codec validation.
#[cfg(test)]
pub(crate) mod fixture_encoding;

include!("cbor/section_01.rs");
include!("cbor/section_02.rs");
include!("cbor/value_limits.rs");
include!("cbor/section_03.rs");

#[cfg(test)]
#[path = "mso_status_cbor_tests.rs"]
mod mso_status_cbor_tests;
