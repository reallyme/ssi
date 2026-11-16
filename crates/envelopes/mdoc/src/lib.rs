// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Protocol-neutral ISO mdoc and DeviceResponse support. Issuer authentication
//! uses COSE_Sign1 via `reallyme-cose`; signed MSO and issuer item bytes use
//! bounded ISO 18013-5 CBOR structures. Transport and SDK bindings remain in
//! their owning repositories.

mod cbor;
mod data_element;
mod decode_issuer_signed;
#[cfg(feature = "mdoc-crypto")]
/// mdoc device authentication validation.
pub mod device_auth;
mod encode_issuer_signed;
mod error;
/// ISO/IEC TS 23220-2 relationship attribute boundary types.
pub mod iso23220;
#[cfg(feature = "mdoc-crypto")]
/// mdoc issuance entry points.
pub mod issue;
#[cfg(feature = "mdoc-crypto")]
/// mdoc issuer authentication validation.
pub mod issuer_auth;
mod legacy_json;
/// mdoc issuer-signed data model.
pub mod model;
mod mso_status;
/// mdoc presentation entry points.
pub mod present;
mod received_cbor;
#[cfg(feature = "mdoc-crypto")]
mod signing_provider;
#[cfg(feature = "mdoc-crypto")]
mod validate_device_key_authorizations;
#[cfg(feature = "mdoc-crypto")]
mod validate_iso_encoding;
#[cfg(feature = "mdoc-crypto")]
mod validate_item_random;
mod validate_mso_status;
#[cfg(feature = "mdoc-crypto")]
mod validate_presented_device_key_authorizations;
mod validation_profile;
#[cfg(feature = "mdoc-crypto")]
mod validity;
#[cfg(feature = "mdoc-crypto")]
/// mdoc verification entry points.
pub mod verify;
#[cfg(feature = "mdoc-crypto")]
mod verify_issuer_items;

include!("exports.rs");

#[cfg(test)]
#[cfg(feature = "mdoc-crypto")]
mod issuer_contract_tests;
