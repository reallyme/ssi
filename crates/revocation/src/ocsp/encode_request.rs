// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::identity::trust::revocation::v1::{
    EncodeOcspRequest, EncodedOcspRequest, OcspCertIdHash,
};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;

use super::limits::valid_certificate;

/// The media type for an RFC 6960 DER request sent using HTTP POST.
pub const OCSP_REQUEST_MEDIA_TYPE: &str = "application/ocsp-request";
/// Nonce length supported by both RFC 9654 responders and the SSI response reader.
pub const OCSP_REQUEST_NONCE_BYTES: usize = 32;

/// Why an OCSP request could not be encoded.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum OcspRequestErrorReason {
    /// A supplied certificate exceeds the DER input budget or cannot be parsed.
    #[error("invalid OCSP request certificate")]
    InvalidCertificate,
    /// The selected issuer does not authenticate the certificate.
    #[error("OCSP request issuer does not match the certificate")]
    IssuerMismatch,
    /// The declared CertID hash is outside the supported set.
    #[error("unsupported OCSP CertID hash")]
    UnsupportedCertIdHash,
    /// The nonce is present with an invalid length or an all-zero value.
    #[error("invalid OCSP request nonce")]
    InvalidNonce,
    /// The validated request could not be encoded within the DER output budget.
    #[error("OCSP request encoding failed")]
    Encoding,
    /// This runtime does not supply the native OCSP backend.
    #[error("OCSP request backend unsupported")]
    Unsupported,
}

/// A failure at the generated OCSP request boundary.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error(transparent)]
pub struct OcspRequestError(#[from] OcspRequestErrorReason);

impl OcspRequestError {
    /// Returns the stable failure reason.
    #[must_use]
    pub const fn reason(self) -> OcspRequestErrorReason {
        self.0
    }
}

impl From<OcspRequestError> for IdentityCoreErrorReason {
    fn from(error: OcspRequestError) -> Self {
        match error.reason() {
            OcspRequestErrorReason::InvalidCertificate | OcspRequestErrorReason::InvalidNonce => {
                Self::IDENTITY_CORE_ERROR_REASON_INVALID_INPUT
            }
            OcspRequestErrorReason::IssuerMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_STATUS_FAILURE
            }
            OcspRequestErrorReason::UnsupportedCertIdHash | OcspRequestErrorReason::Unsupported => {
                Self::IDENTITY_CORE_ERROR_REASON_UNSUPPORTED_ALGORITHM
            }
            OcspRequestErrorReason::Encoding => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_CHECK_FAILED
            }
        }
    }
}

/// Encode an unsigned, single-certificate OCSP request for a selected issuer.
///
/// The caller selects and trusts the issuer under its certificate path policy.
/// The encoder checks that the issuer signed the supplied certificate before
/// deriving the CertID. When supplying a nonce, generate 32 fresh octets with
/// a cryptographic random source and pass the same octets to
/// [`super::parse_ocsp_response_der_with_nonce`] when authenticating the reply.
/// The caller owns transport and responder selection.
///
/// # Errors
///
/// Rejects out-of-bounds input, an invalid certificate or issuer binding,
/// an unsupported hash, and an invalid nonce. Requires `ocsp-openssl` on a
/// native target.
pub fn encode_ocsp_request_der(
    input: &EncodeOcspRequest,
) -> Result<EncodedOcspRequest, OcspRequestError> {
    use OcspRequestErrorReason as Reason;

    let certificate_der = input.certificate_der.as_slice();
    let issuer_der = input.issuer_der.as_slice();
    if !valid_certificate(certificate_der) || !valid_certificate(issuer_der) {
        return Err(Reason::InvalidCertificate.into());
    }
    let algorithm = match input.cert_id_hash.as_known() {
        Some(algorithm @ (OcspCertIdHash::Sha256 | OcspCertIdHash::Sha1)) => algorithm,
        _ => return Err(Reason::UnsupportedCertIdHash.into()),
    };
    let nonce = input.nonce.as_ref().map(|value| value.as_slice());
    if nonce.is_some_and(|bytes| {
        bytes.len() != OCSP_REQUEST_NONCE_BYTES || bytes.iter().all(|&byte| byte == 0)
    }) {
        return Err(Reason::InvalidNonce.into());
    }

    #[cfg(all(feature = "ocsp-openssl", not(target_arch = "wasm32")))]
    {
        super::native::encode_request(certificate_der, issuer_der, algorithm, nonce)
    }
    #[cfg(not(all(feature = "ocsp-openssl", not(target_arch = "wasm32"))))]
    {
        let _ = (algorithm, nonce);
        Err(Reason::Unsupported.into())
    }
}
