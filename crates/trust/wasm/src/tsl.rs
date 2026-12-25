// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

use envelopes_x509::X509Certificate;
use identity_trust_tsl_core::TrustedList;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

include!("generated/tsl_models_api.rs");

impl From<TslSignerTrustFailureReason> for IdentityCoreErrorReason {
    fn from(reason: TslSignerTrustFailureReason) -> Self {
        match reason {
            TslSignerTrustFailureReason::NoValidPath => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TSL_SIGNER_NO_VALID_PATH
            }
            TslSignerTrustFailureReason::InvalidTime => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TSL_SIGNER_INVALID_TIME
            }
            TslSignerTrustFailureReason::ChainLinkPolicy => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TSL_SIGNER_CHAIN_LINK_POLICY
            }
            TslSignerTrustFailureReason::InvalidSignature => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TSL_SIGNER_INVALID_SIGNATURE
            }
            TslSignerTrustFailureReason::Revoked => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TSL_SIGNER_REVOKED
            }
            TslSignerTrustFailureReason::StatusFailure => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TSL_SIGNER_STATUS_FAILURE
            }
            TslSignerTrustFailureReason::Internal => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TSL_SIGNER_INTERNAL
            }
        }
    }
}

impl From<TslWasmError> for IdentityCoreErrorReason {
    fn from(reason: TslWasmError) -> Self {
        match reason {
            TslWasmError::InvalidXml => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TSL_WASM_INVALID_XML
            }
            TslWasmError::InvalidSigner => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TSL_WASM_INVALID_SIGNER
            }
            TslWasmError::TrustFailure(reason) => reason.into(),
            TslWasmError::XmlDsigUnavailable => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TSL_WASM_XMLDSIG_UNAVAILABLE
            }
        }
    }
}

include!("generated/tsl_providers_api.rs");

fn verify_tsl_xml_wasm_impl(
    _name: &str,
    _xml: &str,
    _trust_roots: &[X509Certificate],
    _now: time::OffsetDateTime,
    _policy: envelopes_x509::policy::X509Policy,
) -> Result<TrustedList, TslWasmError> {
    Err(TslWasmError::XmlDsigUnavailable)
}

#[cfg(test)]
#[path = "tsl_proto_error_tests.rs"]
mod proto_error_tests;
