// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Compatibility exports for the shared OpenSSL OCSP verifier.

/// Typed errors for OpenSSL-backed OCSP parsing.
pub mod error;
pub use error::OcspOpenSslError;

/// DER parsing and signature verification for OCSP responses.
#[cfg(not(target_arch = "wasm32"))]
pub mod parse {
    pub use identity_revocation_core::ocsp::{
        parse_ocsp_response_der, parse_ocsp_response_der_with_nonce,
    };
}

#[cfg(not(target_arch = "wasm32"))]
pub use identity_revocation_core::ocsp::ParsedOcspResponse as VerifiedOcspResponse;
#[cfg(not(target_arch = "wasm32"))]
pub use parse::{parse_ocsp_response_der, parse_ocsp_response_der_with_nonce};
