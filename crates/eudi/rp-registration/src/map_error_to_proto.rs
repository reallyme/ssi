// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::reallyme::{
    identity::common::v1::IdentityStackError, identity_core::v1::IdentityCoreErrorReason,
};

use crate::{RegistrationError, RegistrationErrorReason};

impl From<RegistrationErrorReason> for IdentityCoreErrorReason {
    fn from(reason: RegistrationErrorReason) -> Self {
        match reason {
            RegistrationErrorReason::EmptyInput => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_REGISTRATION_EMPTY_INPUT
            }
            RegistrationErrorReason::InputTooLarge => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_REGISTRATION_INPUT_TOO_LARGE
            }
            RegistrationErrorReason::InvalidJson => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_REGISTRATION_INVALID_JSON
            }
            RegistrationErrorReason::DuplicateJsonMember => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_REGISTRATION_DUPLICATE_JSON_MEMBER
            }
            RegistrationErrorReason::ResourceLimitExceeded => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_REGISTRATION_RESOURCE_LIMIT_EXCEEDED
            }
            RegistrationErrorReason::UnknownField => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_REGISTRATION_UNKNOWN_FIELD
            }
            RegistrationErrorReason::MissingField => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_REGISTRATION_MISSING_FIELD
            }
            RegistrationErrorReason::InvalidField => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_REGISTRATION_INVALID_FIELD
            }
            RegistrationErrorReason::InvalidUri => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_REGISTRATION_INVALID_URI
            }
            RegistrationErrorReason::InvalidClaimPath => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_REGISTRATION_INVALID_CLAIM_PATH
            }
            RegistrationErrorReason::UnsupportedProfile => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_REGISTRATION_UNSUPPORTED_PROFILE
            }
            RegistrationErrorReason::PayloadShapeMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_REGISTRATION_PAYLOAD_SHAPE_MISMATCH
            }
            RegistrationErrorReason::InvalidCompactJws => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_REGISTRATION_INVALID_COMPACT_JWS
            }
            RegistrationErrorReason::SignatureVerificationFailed => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_REGISTRATION_SIGNATURE_VERIFICATION_FAILED
            }
            RegistrationErrorReason::AuthenticationReceiptMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_REGISTRATION_AUTHENTICATION_RECEIPT_MISMATCH
            }
            RegistrationErrorReason::MissingSignerCertificate => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_REGISTRATION_MISSING_SIGNER_CERTIFICATE
            }
            RegistrationErrorReason::InvalidCertificate => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_REGISTRATION_INVALID_CERTIFICATE
            }
            RegistrationErrorReason::CertificateProfileMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_REGISTRATION_CERTIFICATE_PROFILE_MISMATCH
            }
            RegistrationErrorReason::SemanticBindingMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_REGISTRATION_SEMANTIC_BINDING_MISMATCH
            }
            RegistrationErrorReason::InvalidValidityInterval => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_REGISTRATION_INVALID_VALIDITY_INTERVAL
            }
            RegistrationErrorReason::OutsideValidityPeriod => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_REGISTRATION_OUTSIDE_VALIDITY_PERIOD
            }
            RegistrationErrorReason::ResponseNotFresh => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_REGISTRATION_RESPONSE_NOT_FRESH
            }
            RegistrationErrorReason::UnboundLegacyAnswer => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_REGISTRATION_UNBOUND_LEGACY_ANSWER
            }
            RegistrationErrorReason::SerializationFailed => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_REGISTRATION_SERIALIZATION_FAILED
            }
            RegistrationErrorReason::CapacityUnavailable => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_REGISTRATION_CAPACITY_UNAVAILABLE
            }
        }
    }
}

impl From<RegistrationError> for IdentityCoreErrorReason {
    fn from(error: RegistrationError) -> Self {
        error.reason().into()
    }
}

impl From<RegistrationError> for IdentityStackError {
    fn from(error: RegistrationError) -> Self {
        match error {
            RegistrationError::Component { failure, .. } => failure.into(),
            RegistrationError::Invalid(reason) => IdentityCoreErrorReason::from(reason).into(),
        }
    }
}
