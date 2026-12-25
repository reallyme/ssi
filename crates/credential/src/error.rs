// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_credential_claims::ClaimsError;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;

include!("generated/error_models_api.rs");

impl From<CredentialCanonicalReason> for IdentityCoreErrorReason {
    fn from(reason: CredentialCanonicalReason) -> Self {
        match reason {
            CredentialCanonicalReason::IntegerOutOfRange => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_CANONICAL_INTEGER_OUT_OF_RANGE
            }
            CredentialCanonicalReason::Hash => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_CANONICAL_HASH
            }
            CredentialCanonicalReason::Encoding => {
                Self::IDENTITY_CORE_ERROR_REASON_CANONICALIZATION_FAILED
            }
        }
    }
}

impl From<CredentialSignatureReason> for IdentityCoreErrorReason {
    fn from(reason: CredentialSignatureReason) -> Self {
        match reason {
            CredentialSignatureReason::UnsupportedAlgorithm => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_SIGNATURE_UNSUPPORTED_ALGORITHM
            }
            CredentialSignatureReason::SigningFailed => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_SIGNATURE_SIGNING_FAILED
            }
            CredentialSignatureReason::VerificationFailed => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_SIGNATURE_VERIFICATION_FAILED
            }
            CredentialSignatureReason::VerificationMethodMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_SIGNATURE_VERIFICATION_METHOD_MISMATCH
            }
        }
    }
}

impl From<CredentialStatusReason> for IdentityCoreErrorReason {
    fn from(reason: CredentialStatusReason) -> Self {
        match reason {
            CredentialStatusReason::StatusPointerMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_POINTER_MISMATCH
            }
            CredentialStatusReason::InvalidEvidence => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_INVALID_EVIDENCE
            }
            CredentialStatusReason::Expired => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_EXPIRED
            }
            CredentialStatusReason::NotYetValid => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_NOT_YET_VALID
            }
            CredentialStatusReason::InvalidSignature => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_INVALID_SIGNATURE
            }
            CredentialStatusReason::Revoked => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_REVOKED
            }
            CredentialStatusReason::Suspended => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_SUSPENDED
            }
            CredentialStatusReason::Unavailable => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_UNAVAILABLE
            }
        }
    }
}

impl From<CredentialValidityReason> for IdentityCoreErrorReason {
    fn from(reason: CredentialValidityReason) -> Self {
        match reason {
            CredentialValidityReason::NotYetValid | CredentialValidityReason::Expired => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_INVALID_VALIDITY_WINDOW
            }
        }
    }
}

impl From<CredentialProtoReason> for IdentityCoreErrorReason {
    fn from(reason: CredentialProtoReason) -> Self {
        match reason {
            CredentialProtoReason::MissingField(_)
            | CredentialProtoReason::InvalidEnum(_)
            | CredentialProtoReason::InvalidTimestamp(_)
            | CredentialProtoReason::InvalidFixedBytes(_) => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_INVALID_ENVELOPE
            }
        }
    }
}

impl From<CredentialInvalidReason> for IdentityCoreErrorReason {
    fn from(reason: CredentialInvalidReason) -> Self {
        match reason {
            CredentialInvalidReason::ProfileClaimsetMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_PROFILE_MISMATCH
            }
            CredentialInvalidReason::InvalidProfileId => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_INVALID_PROFILE_ID
            }
            CredentialInvalidReason::InvalidIssuerId => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_INVALID_ISSUER_ID
            }
            CredentialInvalidReason::InvalidIssuerCountry => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_INVALID_ISSUER_COUNTRY
            }
            CredentialInvalidReason::InvalidValidityWindow => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_INVALID_VALIDITY_WINDOW
            }
            CredentialInvalidReason::InvalidStatusListUrl => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_INVALID_STATUS_LIST_URL
            }
            CredentialInvalidReason::InvalidStatusListIndex => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_INVALID_STATUS_LIST_INDEX
            }
            CredentialInvalidReason::InvalidSubjectId => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_INVALID_SUBJECT_ID
            }
            CredentialInvalidReason::InvalidPublicKeyRef => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_INVALID_PUBLIC_KEY_REF
            }
            CredentialInvalidReason::InvalidIssuerSignature => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_INVALID_ISSUER_SIGNATURE
            }
            CredentialInvalidReason::MissingQeaaCompliance => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_MISSING_QEAA_COMPLIANCE
            }
            CredentialInvalidReason::UnexpectedQeaaCompliance => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_UNEXPECTED_QEAA_COMPLIANCE
            }
            CredentialInvalidReason::PrivateBundleEnvelopeMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_PRIVATE_BUNDLE_ENVELOPE_MISMATCH
            }
        }
    }
}

impl From<CredentialError> for IdentityCoreErrorReason {
    fn from(error: CredentialError) -> Self {
        match error {
            CredentialError::Upstream(failure) => failure.context(),
            CredentialError::InvalidInput(reason) => reason.into(),
            CredentialError::Claims(error) => error.into(),
            CredentialError::Qeaa => Self::IDENTITY_CORE_ERROR_REASON_AUDIT_EVIDENCE_INVALID,
            CredentialError::Canonical(reason) => reason.into(),
            CredentialError::Signature(reason) => reason.into(),
            CredentialError::Status(reason) => reason.into(),
            CredentialError::Validity(reason) => reason.into(),
            CredentialError::Proto(reason) => reason.into(),
        }
    }
}

#[cfg(test)]
#[path = "error_proto_error_tests.rs"]
mod proto_error_tests;

impl reallyme_ssi_proto::upstream_failure::StackErrorSource for CredentialError {
    fn upstream_failure(&self) -> Option<reallyme_ssi_proto::upstream_failure::UpstreamFailure> {
        match self {
            Self::Upstream(failure) => Some(*failure),
            Self::Claims(source) => {
                reallyme_ssi_proto::upstream_failure::StackErrorSource::upstream_failure(source)
            }
            Self::InvalidInput(..)
            | Self::Qeaa
            | Self::Canonical(..)
            | Self::Signature(..)
            | Self::Status(..)
            | Self::Validity(..)
            | Self::Proto(..) => None,
        }
    }
}

include!("generated/error_methods_api.rs");

impl CredentialError {
    fn from_component_impl(
        source: impl reallyme_ssi_proto::upstream_failure::StackErrorSource,
        context: Self,
    ) -> Self {
        match source.upstream_failure() {
            Some(failure) => Self::Upstream(failure.with_context(reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason::from(context))),
            None => context,
        }
    }
}

impl From<CredentialError>
    for reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError
{
    fn from(error: CredentialError) -> Self {
        if let Some(failure) =
            reallyme_ssi_proto::upstream_failure::StackErrorSource::upstream_failure(&error)
        {
            return failure.into();
        }
        reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason::from(error).into()
    }
}
