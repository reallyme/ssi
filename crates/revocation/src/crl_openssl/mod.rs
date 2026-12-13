// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! OpenSSL verification for caller-resolved direct and complete CRLs.

#[cfg(not(target_arch = "wasm32"))]
mod checker;
/// Typed CRL verification errors.
pub mod error;
#[cfg(not(target_arch = "wasm32"))]
mod inspect_extensions;
#[cfg(not(target_arch = "wasm32"))]
mod inspect_scope;
#[cfg(not(target_arch = "wasm32"))]
mod inspect_signed;
/// DER and PEM verification entry points.
#[cfg(not(target_arch = "wasm32"))]
pub mod parse;
/// Opaque verified CRL evidence.
#[cfg(not(target_arch = "wasm32"))]
pub mod parsed_crl;
#[cfg(not(target_arch = "wasm32"))]
mod read_crl_der;

#[cfg(not(target_arch = "wasm32"))]
pub use checker::{CrlChecker, DEFAULT_CRL_ALLOWED_SKEW_SECS, DEFAULT_MAX_CRL_AGE_SECS};
pub use error::CrlError;
#[cfg(not(target_arch = "wasm32"))]
pub use inspect_extensions::{MAX_CRL_ENTRY_EXTENSIONS, MAX_CRL_EXTENSIONS};
#[cfg(not(target_arch = "wasm32"))]
pub use inspect_scope::{MAX_CRL_DISTRIBUTION_POINT_NAMES, MAX_CRL_DISTRIBUTION_POINT_URI_BYTES};
#[cfg(not(target_arch = "wasm32"))]
pub use parse::{
    parse_crl_der_with_env_issuer, parse_crl_der_with_policy, parse_crl_pem_with_env_issuer,
    MAX_CRL_DER_BYTES, MAX_CRL_PEM_BYTES, MAX_CRL_REVOKED_ENTRIES,
};
#[cfg(not(target_arch = "wasm32"))]
pub use parsed_crl::ParsedOpenSslCrl;
pub use reallyme_ssi_proto::generated::proto::identity::trust::revocation::v1::{
    CrlIssuingDistributionPoint, CrlVerificationProfile,
};
