// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

include!("generated/error_models_api.rs");

impl From<TrustedListSignatureProfileErrorReason> for IdentityCoreErrorReason {
    fn from(reason: TrustedListSignatureProfileErrorReason) -> Self {
        match reason {
            TrustedListSignatureProfileErrorReason::InvalidRootElement => {
                Self::IDENTITY_CORE_ERROR_REASON_XMLSEC_POLICY_INVALID_ROOT_ELEMENT
            }
            TrustedListSignatureProfileErrorReason::MissingRootId => {
                Self::IDENTITY_CORE_ERROR_REASON_XMLSEC_POLICY_MISSING_ROOT_ID
            }
            TrustedListSignatureProfileErrorReason::MissingRootElement => {
                Self::IDENTITY_CORE_ERROR_REASON_XMLSEC_POLICY_MISSING_ROOT_ELEMENT
            }
            TrustedListSignatureProfileErrorReason::RetrievalMethodNotAllowed => {
                Self::IDENTITY_CORE_ERROR_REASON_XMLSEC_POLICY_RETRIEVAL_METHOD_NOT_ALLOWED
            }
            TrustedListSignatureProfileErrorReason::KeyInfoReferenceNotAllowed => {
                Self::IDENTITY_CORE_ERROR_REASON_XMLSEC_POLICY_KEY_INFO_REFERENCE_NOT_ALLOWED
            }
            TrustedListSignatureProfileErrorReason::NonSameDocumentReference => {
                Self::IDENTITY_CORE_ERROR_REASON_XMLSEC_POLICY_NON_SAME_DOCUMENT_REFERENCE
            }
            TrustedListSignatureProfileErrorReason::InvalidSignatureProfile => {
                Self::IDENTITY_CORE_ERROR_REASON_XMLSEC_POLICY_INVALID_SIGNATURE_PROFILE
            }
            TrustedListSignatureProfileErrorReason::DuplicateId => {
                Self::IDENTITY_CORE_ERROR_REASON_XMLSEC_POLICY_DUPLICATE_ID
            }
            TrustedListSignatureProfileErrorReason::UnsupportedAlgorithm => {
                Self::IDENTITY_CORE_ERROR_REASON_XMLSEC_POLICY_UNSUPPORTED_ALGORITHM
            }
            TrustedListSignatureProfileErrorReason::SignerBindingMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_XMLSEC_POLICY_SIGNER_BINDING_MISMATCH
            }
            TrustedListSignatureProfileErrorReason::RootTransformProfile => {
                Self::IDENTITY_CORE_ERROR_REASON_XMLSEC_POLICY_ROOT_TRANSFORMS
            }
            TrustedListSignatureProfileErrorReason::InvalidSignedProperties => {
                Self::IDENTITY_CORE_ERROR_REASON_XADES_SIGNED_PROPERTIES
            }
            TrustedListSignatureProfileErrorReason::InvalidSigningCertificate => {
                Self::IDENTITY_CORE_ERROR_REASON_XADES_SIGNING_CERTIFICATE
            }
            TrustedListSignatureProfileErrorReason::InvalidSigningTime => {
                Self::IDENTITY_CORE_ERROR_REASON_XADES_SIGNING_TIME
            }
            TrustedListSignatureProfileErrorReason::InvalidDataObjectFormat => {
                Self::IDENTITY_CORE_ERROR_REASON_XADES_DATA_OBJECT_FORMAT
            }
            TrustedListSignatureProfileErrorReason::SigningCertificateMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_XADES_CERTIFICATE_MISMATCH
            }
            TrustedListSignatureProfileErrorReason::KeyInfoCertificateCount => {
                Self::IDENTITY_CORE_ERROR_REASON_XMLSEC_KEY_INFO_CERTIFICATE_COUNT
            }
        }
    }
}

impl From<TrustedListPolicyErrorReason> for IdentityCoreErrorReason {
    fn from(reason: TrustedListPolicyErrorReason) -> Self {
        match reason {
            TrustedListPolicyErrorReason::InvalidTag => {
                Self::IDENTITY_CORE_ERROR_REASON_TSL_CORE_INVALID_TAG
            }
            TrustedListPolicyErrorReason::InvalidUpdateWindow => {
                Self::IDENTITY_CORE_ERROR_REASON_TSL_CORE_INVALID_UPDATE_WINDOW
            }
            TrustedListPolicyErrorReason::UnauthorizedIssuer => {
                Self::IDENTITY_CORE_ERROR_REASON_TSL_SIGNER_PROFILE_UNAUTHORIZED_ISSUER
            }
            TrustedListPolicyErrorReason::CommunityListLimit => {
                Self::IDENTITY_CORE_ERROR_REASON_TSL_SIGNER_PROFILE_COMMUNITY_LIST_LIMIT
            }
            TrustedListPolicyErrorReason::ExternalSignerCertificateMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_TSL_SIGNER_EXTERNAL_CERTIFICATE_MISMATCH
            }
            TrustedListPolicyErrorReason::InvalidPointerParent => {
                Self::IDENTITY_CORE_ERROR_REASON_TSL_POINTER_INVALID_PARENT
            }
            TrustedListPolicyErrorReason::CountryMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_TSL_SIGNER_PROFILE_COUNTRY_MISMATCH
            }
            TrustedListPolicyErrorReason::OrganizationMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_TSL_SIGNER_PROFILE_ORGANIZATION_MISMATCH
            }
            TrustedListPolicyErrorReason::MissingKeyUsage => {
                Self::IDENTITY_CORE_ERROR_REASON_TSL_SIGNER_PROFILE_MISSING_KEY_USAGE
            }
            TrustedListPolicyErrorReason::InvalidKeyUsage => {
                Self::IDENTITY_CORE_ERROR_REASON_TSL_SIGNER_PROFILE_KEY_USAGE
            }
            TrustedListPolicyErrorReason::MissingSubjectKeyIdentifier => {
                Self::IDENTITY_CORE_ERROR_REASON_TSL_SIGNER_PROFILE_SUBJECT_KEY_IDENTIFIER
            }
            TrustedListPolicyErrorReason::InvalidSubjectKeyIdentifier => {
                Self::IDENTITY_CORE_ERROR_REASON_TSL_SIGNER_PROFILE_INVALID_SUBJECT_KEY_IDENTIFIER
            }
            TrustedListPolicyErrorReason::InvalidBasicConstraints => {
                Self::IDENTITY_CORE_ERROR_REASON_TSL_SIGNER_PROFILE_BASIC_CONSTRAINTS
            }
            TrustedListPolicyErrorReason::InvalidExtendedKeyUsage => {
                Self::IDENTITY_CORE_ERROR_REASON_TSL_SIGNER_PROFILE_EXTENDED_KEY_USAGE
            }
            TrustedListPolicyErrorReason::AlgorithmLifetime => {
                Self::IDENTITY_CORE_ERROR_REASON_TSL_SIGNER_PROFILE_ALGORITHM_LIFETIME
            }
            TrustedListPolicyErrorReason::SignatureProfile(reason) => reason.into(),
            TrustedListPolicyErrorReason::Expired => {
                Self::IDENTITY_CORE_ERROR_REASON_TSL_CORE_EXPIRED
            }
            TrustedListPolicyErrorReason::UnsupportedCriticalExtension => {
                Self::IDENTITY_CORE_ERROR_REASON_TSL_CORE_UNSUPPORTED_CRITICAL_EXTENSION
            }
        }
    }
}

impl From<TrustApiResourceLimitReason> for IdentityCoreErrorReason {
    fn from(reason: TrustApiResourceLimitReason) -> Self {
        match reason {
            TrustApiResourceLimitReason::TooManyTrustRoots => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TRUST_RESOURCE_TOO_MANY_ROOTS
            }
            TrustApiResourceLimitReason::CertificateDerTooLarge => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_X509_RESOURCE_CERTIFICATE_DER_TOO_LARGE
            }
            TrustApiResourceLimitReason::PemBundleTooLarge => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_X509_RESOURCE_CERTIFICATE_PEM_BUNDLE_TOO_LARGE
            }
            TrustApiResourceLimitReason::AllocationFailed => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_RESOURCE_LIMIT_EXCEEDED
            }
        }
    }
}

impl From<TrustPolicyErrorReason> for IdentityCoreErrorReason {
    fn from(reason: TrustPolicyErrorReason) -> Self {
        match reason {
            TrustPolicyErrorReason::UnknownTrustPolicy => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TRUST_POLICY_UNKNOWN_TRUST_POLICY
            }
            TrustPolicyErrorReason::IssuerDistinguishedNameMismatch => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TRUST_POLICY_ISSUER_DISTINGUISHED_NAME_MISMATCH
            }
            TrustPolicyErrorReason::AuthorityKeyIdentifierMismatch => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TRUST_POLICY_AUTHORITY_KEY_IDENTIFIER_MISMATCH
            }
            TrustPolicyErrorReason::MissingAuthorityKeyIdentifier => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TRUST_POLICY_MISSING_AUTHORITY_KEY_IDENTIFIER
            }
            TrustPolicyErrorReason::MissingSubjectKeyIdentifier => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TRUST_POLICY_MISSING_SUBJECT_KEY_IDENTIFIER
            }
            TrustPolicyErrorReason::MissingKeyIdentifiers => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TRUST_POLICY_MISSING_KEY_IDENTIFIERS
            }
        }
    }
}

impl From<TrustApiError> for IdentityCoreErrorReason {
    fn from(reason: TrustApiError) -> Self {
        match reason {
            TrustApiError::TrustedList(reason) => reason.into(),
            TrustApiError::InvalidInput => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TRUST_API_INVALID_INPUT
            }
            TrustApiError::NotTrusted => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TRUST_API_NOT_TRUSTED
            }
            TrustApiError::NotAuthorized => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TRUST_API_NOT_AUTHORIZED
            }
            TrustApiError::ServiceNotActive => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TRUST_API_SERVICE_NOT_ACTIVE
            }
            TrustApiError::ServiceStatusUnknown => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TRUST_API_SERVICE_STATUS_UNKNOWN
            }
            TrustApiError::ServiceTypeUnknown => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TRUST_API_SERVICE_TYPE_UNKNOWN
            }
            TrustApiError::ServiceTypeMismatch => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TRUST_API_SERVICE_TYPE_MISMATCH
            }
            TrustApiError::Revoked => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TRUST_API_REVOKED
            }
            TrustApiError::Suspended => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TRUST_API_SUSPENDED
            }
            TrustApiError::InvalidSignature => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TRUST_API_INVALID_SIGNATURE
            }
            TrustApiError::Policy(reason) => reason.into(),
            TrustApiError::TrustedListPolicy(reason) => reason.into(),
            TrustApiError::ResourceLimit(reason) => reason.into(),
            TrustApiError::BackendFailure => {
                IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TRUST_API_BACKEND_FAILURE
            }
        }
    }
}

#[cfg(test)]
#[path = "error_proto_error_tests.rs"]
mod proto_error_tests;
