// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Stable, privacy-safe did:web errors.

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;

include!("generated/error_models_api.rs");

include!("generated/error_methods_api.rs");

impl DidWebError {
    const fn new_impl(reason: DidWebErrorReason) -> Self {
        Self { reason }
    }
}

impl DidWebHostingError {
    const fn new_impl(reason: DidWebHostingErrorReason) -> Self {
        Self { reason }
    }
}

impl DidWebTransportError {
    const fn new_impl(reason: DidWebTransportErrorReason) -> Self {
        Self { reason }
    }
}

impl From<DidWebTransportError> for DidWebError {
    fn from(error: DidWebTransportError) -> Self {
        let reason = match error.reason {
            DidWebTransportErrorReason::Dns => DidWebErrorReason::DnsResolutionFailed,
            DidWebTransportErrorReason::Network => DidWebErrorReason::NetworkFailure,
            DidWebTransportErrorReason::Tls => DidWebErrorReason::TlsFailure,
            DidWebTransportErrorReason::Timeout => DidWebErrorReason::Timeout,
            DidWebTransportErrorReason::Cancelled => DidWebErrorReason::Cancelled,
        };
        Self::new(reason)
    }
}

impl From<DidWebHostingError> for DidWebError {
    fn from(error: DidWebHostingError) -> Self {
        let reason = match error.reason {
            DidWebHostingErrorReason::Unauthenticated => DidWebErrorReason::ProviderUnauthenticated,
            DidWebHostingErrorReason::Policy => DidWebErrorReason::ProviderPolicyViolation,
            DidWebHostingErrorReason::Failure => DidWebErrorReason::ProviderFailure,
        };
        Self::new(reason)
    }
}

impl From<DidWebErrorReason> for IdentityCoreErrorReason {
    fn from(reason: DidWebErrorReason) -> Self {
        match reason {
            DidWebErrorReason::InvalidPrefix => Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_PREFIX,
            DidWebErrorReason::UnsupportedMethod => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_UNSUPPORTED_METHOD
            }
            DidWebErrorReason::IdentifierTooLong => {
                Self::IDENTITY_CORE_ERROR_REASON_RESOURCE_LIMIT_EXCEEDED
            }
            DidWebErrorReason::InvalidDomain => Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_DOMAIN,
            DidWebErrorReason::InvalidPort => Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_PORT,
            DidWebErrorReason::InvalidPath | DidWebErrorReason::InvalidPercentEncoding => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_PATH
            }
            DidWebErrorReason::InvalidDidUrl => Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_URL,
            DidWebErrorReason::InvalidDocument => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_DOCUMENT
            }
            DidWebErrorReason::JsonLdProcessorUnavailable => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_JSON_LD_PROCESSOR_UNAVAILABLE
            }
            DidWebErrorReason::InvalidJsonLd => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_JSON_LD
            }
            DidWebErrorReason::DocumentIdentifierMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_DOCUMENT_IDENTIFIER_MISMATCH
            }
            DidWebErrorReason::InvalidVerificationMethod => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_VERIFICATION_METHOD
            }
            DidWebErrorReason::InvalidController => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_CONTROLLER_MISMATCH
            }
            DidWebErrorReason::UnresolvedRelationshipReference => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_RESOURCE_NOT_FOUND
            }
            DidWebErrorReason::InvalidService => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_SERVICE
            }
            DidWebErrorReason::JsonDepthExceeded => {
                Self::IDENTITY_CORE_ERROR_REASON_RESOURCE_LIMIT_EXCEEDED
            }
            DidWebErrorReason::HttpsRequired
            | DidWebErrorReason::DestinationDenied
            | DidWebErrorReason::DnsRebindingDetected
            | DidWebErrorReason::ProviderPolicyViolation => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_WEB_POLICY_VIOLATION
            }
            DidWebErrorReason::RedirectPolicyViolation => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_WEB_REDIRECT_REJECTED
            }
            DidWebErrorReason::DnsResolutionFailed | DidWebErrorReason::NetworkFailure => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_WEB_NETWORK_FAILURE
            }
            DidWebErrorReason::TlsFailure => Self::IDENTITY_CORE_ERROR_REASON_DID_WEB_TLS_FAILURE,
            DidWebErrorReason::Timeout => Self::IDENTITY_CORE_ERROR_REASON_DID_WEB_TIMEOUT,
            DidWebErrorReason::Cancelled => Self::IDENTITY_CORE_ERROR_REASON_DID_WEB_CANCELLED,
            DidWebErrorReason::UnsupportedMediaType => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_WEB_MEDIA_TYPE_REJECTED
            }
            DidWebErrorReason::ResponseTooLarge => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_WEB_RESPONSE_TOO_LARGE
            }
            DidWebErrorReason::HttpStatusRejected => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_WEB_HTTP_STATUS_REJECTED
            }
            DidWebErrorReason::ProviderUnavailable => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_WEB_PROVIDER_UNAVAILABLE
            }
            DidWebErrorReason::ProviderUnauthenticated => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_WEB_PROVIDER_UNAUTHENTICATED
            }
            DidWebErrorReason::ProviderFailure => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_WEB_PROVIDER_FAILURE
            }
        }
    }
}

impl DidWebJsonLdError {
    const fn new_impl(reason: DidWebJsonLdErrorReason) -> Self {
        Self { reason }
    }
}

impl From<DidWebError> for IdentityCoreErrorReason {
    fn from(error: DidWebError) -> Self {
        error.reason.into()
    }
}

#[cfg(test)]
#[path = "lib_proto_error_tests.rs"]
mod proto_error_tests;
