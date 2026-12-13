// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Compatibility exports for the shared OpenSSL CRL verifier.

pub use identity_revocation_core::crl_openssl::{error, CrlError};
#[cfg(not(target_arch = "wasm32"))]
pub use identity_revocation_core::crl_openssl::{
    parse, parse_crl_der_with_env_issuer, parse_crl_pem_with_env_issuer, parsed_crl, CrlChecker,
    ParsedOpenSslCrl, DEFAULT_CRL_ALLOWED_SKEW_SECS, DEFAULT_MAX_CRL_AGE_SECS, MAX_CRL_DER_BYTES,
    MAX_CRL_ENTRY_EXTENSIONS, MAX_CRL_EXTENSIONS, MAX_CRL_PEM_BYTES, MAX_CRL_REVOKED_ENTRIES,
};
