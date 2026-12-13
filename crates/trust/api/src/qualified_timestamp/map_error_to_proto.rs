// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

use super::qualified_signature::workflow::{
    QualifiedSignatureStoreError, QualifiedSignatureWorkflowError, QualifiedSigningProviderError,
    SignatureValidationExtensionError,
};
use super::qualified_signature::QualifiedJadesValidationError;
use super::{
    QualifiedTimestampArchiveError, QualifiedTimestampCreationError,
    QualifiedTimestampRenewalError, QualifiedTimestampStatusError,
    QualifiedTimestampVerificationError,
};

impl From<QualifiedJadesValidationError> for IdentityCoreErrorReason {
    fn from(error: QualifiedJadesValidationError) -> Self {
        match error {
            QualifiedJadesValidationError::Input => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_API_INVALID_INPUT
            }
            QualifiedJadesValidationError::Certificate => {
                Self::IDENTITY_CORE_ERROR_REASON_JADES_INVALID_SIGNING_CERTIFICATE
            }
            QualifiedJadesValidationError::Jades(source) => source.into(),
            QualifiedJadesValidationError::Document
            | QualifiedJadesValidationError::TimestampBinding => {
                Self::IDENTITY_CORE_ERROR_REASON_INVALID_PROOF
            }
            QualifiedJadesValidationError::Policy => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_POLICY_NOT_SATISFIED
            }
            QualifiedJadesValidationError::TimestampArchive(source) => source.into(),
            QualifiedJadesValidationError::TimestampRequest(source) => source.into(),
            QualifiedJadesValidationError::Authorization(source) => source.into(),
        }
    }
}

impl From<QualifiedSignatureStoreError> for IdentityCoreErrorReason {
    fn from(error: QualifiedSignatureStoreError) -> Self {
        match error {
            QualifiedSignatureStoreError::Unavailable => {
                Self::IDENTITY_CORE_ERROR_REASON_BACKEND_UNAVAILABLE
            }
            QualifiedSignatureStoreError::InvalidRecord => {
                Self::IDENTITY_CORE_ERROR_REASON_INVALID_STATE
            }
        }
    }
}

impl From<QualifiedSigningProviderError> for IdentityCoreErrorReason {
    fn from(error: QualifiedSigningProviderError) -> Self {
        match error {
            QualifiedSigningProviderError::Unavailable => {
                Self::IDENTITY_CORE_ERROR_REASON_BACKEND_UNAVAILABLE
            }
            QualifiedSigningProviderError::Rejected => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_API_NOT_AUTHORIZED
            }
        }
    }
}

impl From<QualifiedSignatureWorkflowError> for IdentityCoreErrorReason {
    fn from(error: QualifiedSignatureWorkflowError) -> Self {
        match error {
            QualifiedSignatureWorkflowError::Input => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_API_INVALID_INPUT
            }
            QualifiedSignatureWorkflowError::NotFound
            | QualifiedSignatureWorkflowError::Conflict => {
                Self::IDENTITY_CORE_ERROR_REASON_INVALID_STATE
            }
            QualifiedSignatureWorkflowError::Expired => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_INVALID_TIME
            }
            QualifiedSignatureWorkflowError::Authorization => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_API_NOT_AUTHORIZED
            }
            QualifiedSignatureWorkflowError::ProviderBinding => {
                Self::IDENTITY_CORE_ERROR_REASON_INVALID_PROOF
            }
            QualifiedSignatureWorkflowError::Validation(source) => source.into(),
            QualifiedSignatureWorkflowError::Provider(source) => source.into(),
            QualifiedSignatureWorkflowError::Store(source) => source.into(),
        }
    }
}

impl From<SignatureValidationExtensionError> for IdentityCoreErrorReason {
    fn from(error: SignatureValidationExtensionError) -> Self {
        match error {
            SignatureValidationExtensionError::MissingInput => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_API_INVALID_INPUT
            }
            SignatureValidationExtensionError::Signature(source) => source.into(),
            SignatureValidationExtensionError::FutureRenewal => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_INVALID_TIME
            }
            SignatureValidationExtensionError::Renewal(source) => source.into(),
        }
    }
}

impl From<QualifiedTimestampVerificationError> for IdentityCoreErrorReason {
    fn from(error: QualifiedTimestampVerificationError) -> Self {
        match error {
            QualifiedTimestampVerificationError::ProfileRequired => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_POLICY_NOT_SATISFIED
            }
            QualifiedTimestampVerificationError::CertificateStatusRequired => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_FAILURE_REASON_STATUS_UNAVAILABLE
            }
            QualifiedTimestampVerificationError::Timestamp(source) => source.into(),
            QualifiedTimestampVerificationError::SignerEvidence => {
                Self::IDENTITY_CORE_ERROR_REASON_INVALID_PROOF
            }
            QualifiedTimestampVerificationError::TrustedService(source) => source.into(),
        }
    }
}

impl From<QualifiedTimestampArchiveError> for IdentityCoreErrorReason {
    fn from(error: QualifiedTimestampArchiveError) -> Self {
        match error {
            QualifiedTimestampArchiveError::MissingInput => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_API_INVALID_INPUT
            }
            QualifiedTimestampArchiveError::TrustedListMismatch
            | QualifiedTimestampArchiveError::TrustAnchorsMismatch
            | QualifiedTimestampArchiveError::ReceiptMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_PROTO_INVALID_DECISION_EVIDENCE
            }
            QualifiedTimestampArchiveError::Verification(source) => source.into(),
        }
    }
}

impl From<QualifiedTimestampCreationError> for IdentityCoreErrorReason {
    fn from(error: QualifiedTimestampCreationError) -> Self {
        match error {
            QualifiedTimestampCreationError::MissingInput
            | QualifiedTimestampCreationError::InvalidEndpoint => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_API_INVALID_INPUT
            }
            QualifiedTimestampCreationError::Authority(source) => source.into(),
            QualifiedTimestampCreationError::InvalidTime => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_INVALID_TIME
            }
            QualifiedTimestampCreationError::Request(source) => source.into(),
            QualifiedTimestampCreationError::Transport => {
                Self::IDENTITY_CORE_ERROR_REASON_BACKEND_UNAVAILABLE
            }
            QualifiedTimestampCreationError::HttpResponse => {
                Self::IDENTITY_CORE_ERROR_REASON_INVALID_ENCODING
            }
            QualifiedTimestampCreationError::ResponseTooLarge => {
                Self::IDENTITY_CORE_ERROR_REASON_RESOURCE_LIMIT_EXCEEDED
            }
            QualifiedTimestampCreationError::Verification(source) => source.into(),
        }
    }
}

impl From<QualifiedTimestampStatusError> for IdentityCoreErrorReason {
    fn from(error: QualifiedTimestampStatusError) -> Self {
        match error {
            QualifiedTimestampStatusError::MissingTimestamp => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_API_INVALID_INPUT
            }
            QualifiedTimestampStatusError::Timestamp(source) => source.into(),
            QualifiedTimestampStatusError::Qualification(source) => source.into(),
        }
    }
}

impl From<QualifiedTimestampRenewalError> for IdentityCoreErrorReason {
    fn from(error: QualifiedTimestampRenewalError) -> Self {
        match error {
            QualifiedTimestampRenewalError::MissingInput => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_API_INVALID_INPUT
            }
            QualifiedTimestampRenewalError::Archive(source) => source.into(),
            QualifiedTimestampRenewalError::Timestamp(source) => source.into(),
            QualifiedTimestampRenewalError::Commitment => {
                Self::IDENTITY_CORE_ERROR_REASON_INVALID_PROOF
            }
            QualifiedTimestampRenewalError::Status(source) => source.into(),
            QualifiedTimestampRenewalError::PriorAuthorityStatus => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_FAILURE_REASON_STATUS
            }
            QualifiedTimestampRenewalError::Create(source) => source.into(),
            QualifiedTimestampRenewalError::Succession => {
                Self::IDENTITY_CORE_ERROR_REASON_TRUST_POLICY_NOT_SATISFIED
            }
        }
    }
}
