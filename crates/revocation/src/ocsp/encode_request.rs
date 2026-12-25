// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::identity::trust::revocation::v1::{
    EncodeOcspRequest, EncodedOcspRequest, OcspCertIdHash,
};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;

use super::limits::valid_certificate;

include!("generated/encode_request_symbols_api.rs");

include!("generated/encode_request_models_api.rs");

include!("generated/encode_request_methods_api.rs");

impl OcspRequestError {
    const fn reason_impl(self) -> OcspRequestErrorReason {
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

include!("generated/encode_request_operations_api.rs");

fn encode_ocsp_request_der_impl(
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
