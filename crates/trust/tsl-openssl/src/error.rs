// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

include!("generated/error_models_api.rs");

impl From<TslSignatureProfileFailureReason> for IdentityCoreErrorReason {
    fn from(reason: TslSignatureProfileFailureReason) -> Self {
        match reason {
            TslSignatureProfileFailureReason::InvalidRootElement => {
                Self::IDENTITY_CORE_ERROR_REASON_XMLSEC_POLICY_INVALID_ROOT_ELEMENT
            }
            TslSignatureProfileFailureReason::MissingRootId => {
                Self::IDENTITY_CORE_ERROR_REASON_XMLSEC_POLICY_MISSING_ROOT_ID
            }
            TslSignatureProfileFailureReason::MissingRootElement => {
                Self::IDENTITY_CORE_ERROR_REASON_XMLSEC_POLICY_MISSING_ROOT_ELEMENT
            }
            TslSignatureProfileFailureReason::RetrievalMethodNotAllowed => {
                Self::IDENTITY_CORE_ERROR_REASON_XMLSEC_POLICY_RETRIEVAL_METHOD_NOT_ALLOWED
            }
            TslSignatureProfileFailureReason::KeyInfoReferenceNotAllowed => {
                Self::IDENTITY_CORE_ERROR_REASON_XMLSEC_POLICY_KEY_INFO_REFERENCE_NOT_ALLOWED
            }
            TslSignatureProfileFailureReason::NonSameDocumentReference => {
                Self::IDENTITY_CORE_ERROR_REASON_XMLSEC_POLICY_NON_SAME_DOCUMENT_REFERENCE
            }
            TslSignatureProfileFailureReason::InvalidSignatureProfile => {
                Self::IDENTITY_CORE_ERROR_REASON_XMLSEC_POLICY_INVALID_SIGNATURE_PROFILE
            }
            TslSignatureProfileFailureReason::DuplicateId => {
                Self::IDENTITY_CORE_ERROR_REASON_XMLSEC_POLICY_DUPLICATE_ID
            }
            TslSignatureProfileFailureReason::UnsupportedAlgorithm => {
                Self::IDENTITY_CORE_ERROR_REASON_XMLSEC_POLICY_UNSUPPORTED_ALGORITHM
            }
            TslSignatureProfileFailureReason::SignerBindingMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_XMLSEC_POLICY_SIGNER_BINDING_MISMATCH
            }
            TslSignatureProfileFailureReason::RootTransformProfile => {
                Self::IDENTITY_CORE_ERROR_REASON_XMLSEC_POLICY_ROOT_TRANSFORMS
            }
            TslSignatureProfileFailureReason::InvalidSignedProperties => {
                Self::IDENTITY_CORE_ERROR_REASON_XADES_SIGNED_PROPERTIES
            }
            TslSignatureProfileFailureReason::InvalidSigningCertificate => {
                Self::IDENTITY_CORE_ERROR_REASON_XADES_SIGNING_CERTIFICATE
            }
            TslSignatureProfileFailureReason::InvalidSigningTime => {
                Self::IDENTITY_CORE_ERROR_REASON_XADES_SIGNING_TIME
            }
            TslSignatureProfileFailureReason::InvalidDataObjectFormat => {
                Self::IDENTITY_CORE_ERROR_REASON_XADES_DATA_OBJECT_FORMAT
            }
            TslSignatureProfileFailureReason::SigningCertificateMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_XADES_CERTIFICATE_MISMATCH
            }
            TslSignatureProfileFailureReason::KeyInfoCertificateCount => {
                Self::IDENTITY_CORE_ERROR_REASON_XMLSEC_KEY_INFO_CERTIFICATE_COUNT
            }
        }
    }
}

impl From<TslTrustRootErrorReason> for IdentityCoreErrorReason {
    fn from(reason: TslTrustRootErrorReason) -> Self {
        match reason {
            TslTrustRootErrorReason::Empty => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TRUST_API_INVALID_INPUT
            }
            TslTrustRootErrorReason::TooManyTrustRoots => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TRUST_RESOURCE_TOO_MANY_ROOTS
            }
            TslTrustRootErrorReason::CertificateDerTooLarge => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_X509_RESOURCE_CERTIFICATE_DER_TOO_LARGE
            }
            TslTrustRootErrorReason::PemBundleTooLarge => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_X509_RESOURCE_CERTIFICATE_PEM_BUNDLE_TOO_LARGE
            }
            TslTrustRootErrorReason::AllocationFailed => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_RESOURCE_LIMIT_EXCEEDED
            }
            TslTrustRootErrorReason::InvalidCertificateDer => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_X509_INVALID_DER
            }
        }
    }
}

impl From<TslSignerProfileFailureReason> for IdentityCoreErrorReason {
    fn from(reason: TslSignerProfileFailureReason) -> Self {
        match reason {
            TslSignerProfileFailureReason::UnauthorizedIssuer => {
                Self::IDENTITY_CORE_ERROR_REASON_TSL_SIGNER_PROFILE_UNAUTHORIZED_ISSUER
            }
            TslSignerProfileFailureReason::CommunityListLimit => {
                Self::IDENTITY_CORE_ERROR_REASON_TSL_SIGNER_PROFILE_COMMUNITY_LIST_LIMIT
            }
            TslSignerProfileFailureReason::CountryMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_TSL_SIGNER_PROFILE_COUNTRY_MISMATCH
            }
            TslSignerProfileFailureReason::OrganizationMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_TSL_SIGNER_PROFILE_ORGANIZATION_MISMATCH
            }
            TslSignerProfileFailureReason::MissingKeyUsage => {
                Self::IDENTITY_CORE_ERROR_REASON_TSL_SIGNER_PROFILE_MISSING_KEY_USAGE
            }
            TslSignerProfileFailureReason::InvalidKeyUsage => {
                Self::IDENTITY_CORE_ERROR_REASON_TSL_SIGNER_PROFILE_KEY_USAGE
            }
            TslSignerProfileFailureReason::MissingSubjectKeyIdentifier => {
                Self::IDENTITY_CORE_ERROR_REASON_TSL_SIGNER_PROFILE_SUBJECT_KEY_IDENTIFIER
            }
            TslSignerProfileFailureReason::InvalidSubjectKeyIdentifier => {
                Self::IDENTITY_CORE_ERROR_REASON_TSL_SIGNER_PROFILE_INVALID_SUBJECT_KEY_IDENTIFIER
            }
            TslSignerProfileFailureReason::InvalidBasicConstraints => {
                Self::IDENTITY_CORE_ERROR_REASON_TSL_SIGNER_PROFILE_BASIC_CONSTRAINTS
            }
            TslSignerProfileFailureReason::InvalidExtendedKeyUsage => {
                Self::IDENTITY_CORE_ERROR_REASON_TSL_SIGNER_PROFILE_EXTENDED_KEY_USAGE
            }
            TslSignerProfileFailureReason::AlgorithmLifetime => {
                Self::IDENTITY_CORE_ERROR_REASON_TSL_SIGNER_PROFILE_ALGORITHM_LIFETIME
            }
        }
    }
}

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
            TslSignerTrustFailureReason::ResourceLimit => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TSL_SIGNER_RESOURCE_LIMIT
            }
            TslSignerTrustFailureReason::Rejected => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TSL_SIGNER_REJECTED
            }
            TslSignerTrustFailureReason::Indeterminate => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TSL_SIGNER_INDETERMINATE
            }
        }
    }
}

impl From<TslOpenSslError> for IdentityCoreErrorReason {
    fn from(reason: TslOpenSslError) -> Self {
        match reason {
            TslOpenSslError::TrustedList(reason) => reason.into(),
            TslOpenSslError::InvalidXml => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TSL_OPENSSL_INVALID_XML
            }
            TslOpenSslError::InvalidTag => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TSL_CORE_INVALID_TAG
            }
            TslOpenSslError::InvalidUpdateWindow => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TSL_CORE_INVALID_UPDATE_WINDOW
            }
            TslOpenSslError::InvalidSignature => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TSL_OPENSSL_INVALID_SIGNATURE
            }
            TslOpenSslError::InvalidSigner => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TSL_OPENSSL_INVALID_SIGNER
            }
            TslOpenSslError::ExternalSignerCertificateMismatch => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TSL_SIGNER_EXTERNAL_CERTIFICATE_MISMATCH
            }
            TslOpenSslError::InvalidPointerParent => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TSL_POINTER_INVALID_PARENT
            }
            TslOpenSslError::TrustRoots(reason) => reason.into(),
            TslOpenSslError::TrustFailure(reason) => reason.into(),
            TslOpenSslError::SignerProfile(reason) => reason.into(),
            TslOpenSslError::SignatureProfile(reason) => reason.into(),
            TslOpenSslError::ExpiredTrustedList => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TSL_CORE_EXPIRED
            }
            TslOpenSslError::UnsupportedCriticalExtension => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TSL_CORE_UNSUPPORTED_CRITICAL_EXTENSION
            }
            TslOpenSslError::BackendUnavailable => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TSL_OPENSSL_BACKEND_UNAVAILABLE
            }
            TslOpenSslError::Internal => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TSL_OPENSSL_INTERNAL
            }
        }
    }
}

#[cfg(test)]
#[path = "error_proto_error_tests.rs"]
mod proto_error_tests;
