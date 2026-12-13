// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{limits::validate_ocsp_inputs, OcspError, ParsedOcspResponse};

/// Verify a DER OCSP response for the exact certificate and its trusted issuer.
///
/// Use the nonce-aware variant when the request included a nonce. The receipt
/// authenticates the status and timestamps. Use [`super::OcspChecker`] to apply
/// freshness policy before making a revocation decision.
pub fn parse_ocsp_response_der(
    response_der: &[u8],
    certificate_der: &[u8],
    issuer_der: &[u8],
    extra_certificates_der: &[Vec<u8>],
    now_unix: u64,
) -> Result<ParsedOcspResponse, OcspError> {
    parse_ocsp_response_der_with_nonce(
        response_der,
        certificate_der,
        issuer_der,
        extra_certificates_der,
        now_unix,
        None,
    )
}

/// Verify a DER OCSP response and require a matching signed nonce when supplied.
///
/// The additional certificates can build a responder chain but cannot act as
/// trust anchors. The native verifier is available with `ocsp-openssl`; other
/// builds return [`OcspError::Unsupported`] for well-formed input bounds.
pub fn parse_ocsp_response_der_with_nonce(
    response_der: &[u8],
    certificate_der: &[u8],
    issuer_der: &[u8],
    extra_certificates_der: &[Vec<u8>],
    now_unix: u64,
    expected_nonce: Option<&[u8]>,
) -> Result<ParsedOcspResponse, OcspError> {
    validate_ocsp_inputs(
        response_der,
        certificate_der,
        issuer_der,
        extra_certificates_der,
    )?;
    #[cfg(all(feature = "ocsp-openssl", not(target_arch = "wasm32")))]
    {
        super::native::verify(
            response_der,
            certificate_der,
            issuer_der,
            extra_certificates_der,
            now_unix,
            expected_nonce,
        )
    }
    #[cfg(not(all(feature = "ocsp-openssl", not(target_arch = "wasm32"))))]
    {
        let _ = (now_unix, expected_nonce);
        Err(OcspError::Unsupported)
    }
}
