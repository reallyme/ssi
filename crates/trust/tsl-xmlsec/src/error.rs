// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

include!("generated/error_models_api.rs");

impl From<XmlSecTrustRootErrorReason> for IdentityCoreErrorReason {
    fn from(reason: XmlSecTrustRootErrorReason) -> Self {
        match reason {
            XmlSecTrustRootErrorReason::Empty => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TRUST_API_INVALID_INPUT
            }
            XmlSecTrustRootErrorReason::TooManyTrustRoots => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TRUST_RESOURCE_TOO_MANY_ROOTS
            }
            XmlSecTrustRootErrorReason::CertificateDerTooLarge => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_X509_RESOURCE_CERTIFICATE_DER_TOO_LARGE
            }
            XmlSecTrustRootErrorReason::InvalidCertificateDer => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_X509_INVALID_DER
            }
        }
    }
}

impl From<XmlSecPolicyViolationReason> for IdentityCoreErrorReason {
    fn from(reason: XmlSecPolicyViolationReason) -> Self {
        match reason {
            XmlSecPolicyViolationReason::InvalidRootElement => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_XMLSEC_POLICY_INVALID_ROOT_ELEMENT
            }
            XmlSecPolicyViolationReason::MissingRootId => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_XMLSEC_POLICY_MISSING_ROOT_ID
            }
            XmlSecPolicyViolationReason::MissingRootElement => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_XMLSEC_POLICY_MISSING_ROOT_ELEMENT
            }
            XmlSecPolicyViolationReason::RetrievalMethodNotAllowed => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_XMLSEC_POLICY_RETRIEVAL_METHOD_NOT_ALLOWED
            }
            XmlSecPolicyViolationReason::KeyInfoReferenceNotAllowed => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_XMLSEC_POLICY_KEY_INFO_REFERENCE_NOT_ALLOWED
            }
            XmlSecPolicyViolationReason::NonSameDocumentReference => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_XMLSEC_POLICY_NON_SAME_DOCUMENT_REFERENCE
            }
            XmlSecPolicyViolationReason::InvalidSignatureProfile => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_XMLSEC_POLICY_INVALID_SIGNATURE_PROFILE
            }
            XmlSecPolicyViolationReason::DuplicateId => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_XMLSEC_POLICY_DUPLICATE_ID
            }
            XmlSecPolicyViolationReason::UnsupportedAlgorithm => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_XMLSEC_POLICY_UNSUPPORTED_ALGORITHM
            }
            XmlSecPolicyViolationReason::SignerBindingMismatch => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_XMLSEC_POLICY_SIGNER_BINDING_MISMATCH
            }
            XmlSecPolicyViolationReason::RootTransformProfile => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_XMLSEC_POLICY_ROOT_TRANSFORMS
            }
            XmlSecPolicyViolationReason::InvalidSignedProperties => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_XADES_SIGNED_PROPERTIES
            }
            XmlSecPolicyViolationReason::InvalidSigningCertificate => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_XADES_SIGNING_CERTIFICATE
            }
            XmlSecPolicyViolationReason::InvalidSigningTime => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_XADES_SIGNING_TIME
            }
            XmlSecPolicyViolationReason::InvalidDataObjectFormat => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_XADES_DATA_OBJECT_FORMAT
            }
            XmlSecPolicyViolationReason::SigningCertificateMismatch => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_XADES_CERTIFICATE_MISMATCH
            }
            XmlSecPolicyViolationReason::KeyInfoCertificateCount => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_XMLSEC_KEY_INFO_CERTIFICATE_COUNT
            }
        }
    }
}

impl From<XmlSecError> for IdentityCoreErrorReason {
    fn from(reason: XmlSecError) -> Self {
        match reason {
            XmlSecError::BackendUnavailable => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_XMLSEC_BACKEND_UNAVAILABLE
            }
            XmlSecError::PolicyViolation(reason) => reason.into(),
            XmlSecError::TrustRoots(reason) => reason.into(),
            XmlSecError::InvalidSignature => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_XMLSEC_INVALID_SIGNATURE
            }
            XmlSecError::SchemaValidationFailed => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_XMLSEC_SCHEMA_VALIDATION_FAILED
            }
            XmlSecError::Internal => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_XMLSEC_INTERNAL
            }
        }
    }
}

#[cfg(test)]
#[path = "error_proto_error_tests.rs"]
mod proto_error_tests;
