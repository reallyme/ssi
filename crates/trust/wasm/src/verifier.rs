// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use envelopes_x509::{verify_chain_signatures_pure_rust, X509Chain, X509Error};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use reallyme_trust_core::{SignatureVerifier, SignatureVerifyError};
use time::OffsetDateTime;

/// Portable certificate signature verifier for WASM and mobile compositions.
///
/// Algorithm ownership remains in `reallyme/crypto`; this adapter only maps
/// the X.509 package's bounded, typed result into the trust-policy interface.
pub struct WasmSignatureVerifier;

impl WasmSignatureVerifier {
    /// Construct the stateless portable certificate signature verifier.
    pub const fn new() -> Self {
        Self
    }
}

impl Default for WasmSignatureVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl SignatureVerifier for WasmSignatureVerifier {
    fn verify_chain(
        &self,
        chain: &X509Chain,
        _now: OffsetDateTime,
    ) -> Result<(), SignatureVerifyError> {
        verify_chain_signatures_pure_rust(chain).map_err(map_x509_error)
    }
}

fn map_x509_error(error: X509Error) -> SignatureVerifyError {
    match IdentityCoreErrorReason::from(error) {
        IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_X509_SIGNATURE_UNSUPPORTED_ALGORITHM => SignatureVerifyError::UnsupportedAlgorithm,
        IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_X509_SIGNATURE_INVALID_SIGNATURE
        | IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_X509_SIGNATURE_CHAIN_ISSUER_MISMATCH => SignatureVerifyError::InvalidSignature,
        _ => SignatureVerifyError::BackendFailure,
    }
}
