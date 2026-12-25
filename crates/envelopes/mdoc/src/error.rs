// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;

mod map_stack_error;

include!("generated/error_models_api.rs");

impl From<MdocInvalidInputReason> for IdentityCoreErrorReason {
    fn from(reason: MdocInvalidInputReason) -> Self {
        match reason {
            MdocInvalidInputReason::EmptyDocType => {
                Self::IDENTITY_CORE_ERROR_REASON_MDOC_EMPTY_DOCTYPE
            }
            MdocInvalidInputReason::EmptyDeviceKey => {
                Self::IDENTITY_CORE_ERROR_REASON_MDOC_EMPTY_DEVICE_KEY
            }
            MdocInvalidInputReason::InvalidValidityWindow => {
                Self::IDENTITY_CORE_ERROR_REASON_MDOC_INVALID_VALIDITY_WINDOW
            }
            MdocInvalidInputReason::EmptyElements => {
                Self::IDENTITY_CORE_ERROR_REASON_MDOC_EMPTY_ELEMENTS
            }
            MdocInvalidInputReason::TooManyElements => {
                Self::IDENTITY_CORE_ERROR_REASON_MDOC_TOO_MANY_ELEMENTS
            }
            MdocInvalidInputReason::TooManyNamespaces => {
                Self::IDENTITY_CORE_ERROR_REASON_MDOC_TOO_MANY_NAMESPACES
            }
            MdocInvalidInputReason::TooManyElementsPerNamespace => {
                Self::IDENTITY_CORE_ERROR_REASON_MDOC_TOO_MANY_ELEMENTS_PER_NAMESPACE
            }
            MdocInvalidInputReason::TooManyDocuments => {
                Self::IDENTITY_CORE_ERROR_REASON_MDOC_TOO_MANY_DOCUMENTS
            }
            MdocInvalidInputReason::CborDepthExceeded => {
                Self::IDENTITY_CORE_ERROR_REASON_MDOC_CBOR_DEPTH_EXCEEDED
            }
            MdocInvalidInputReason::CborMapTooLarge => {
                Self::IDENTITY_CORE_ERROR_REASON_MDOC_CBOR_MAP_TOO_LARGE
            }
            MdocInvalidInputReason::DuplicateCborMapKey => {
                Self::IDENTITY_CORE_ERROR_REASON_INVALID_INPUT
            }
            MdocInvalidInputReason::CborArrayTooLarge => {
                Self::IDENTITY_CORE_ERROR_REASON_MDOC_CBOR_ARRAY_TOO_LARGE
            }
            MdocInvalidInputReason::CborInputTooLarge
            | MdocInvalidInputReason::CborTooManyItems
            | MdocInvalidInputReason::ElementValueTooLarge
            | MdocInvalidInputReason::TotalElementValuesTooLarge
            | MdocInvalidInputReason::IdentifierTooLong
            | MdocInvalidInputReason::KeyInfoTooLarge => {
                Self::IDENTITY_CORE_ERROR_REASON_RESOURCE_LIMIT_EXCEEDED
            }
            MdocInvalidInputReason::EmptyNamespace => {
                Self::IDENTITY_CORE_ERROR_REASON_MDOC_EMPTY_NAMESPACE
            }
            MdocInvalidInputReason::EmptyElementIdentifier => {
                Self::IDENTITY_CORE_ERROR_REASON_MDOC_EMPTY_ELEMENT_IDENTIFIER
            }
            MdocInvalidInputReason::DuplicateElementIdentifier
            | MdocInvalidInputReason::DuplicateDigestIdentifier => {
                Self::IDENTITY_CORE_ERROR_REASON_MDOC_MALFORMED_ISSUER_SIGNED_ITEM
            }
            MdocInvalidInputReason::MalformedIso23220Relationship
            | MdocInvalidInputReason::DuplicateIso23220PersonalDataIdentifier => {
                Self::IDENTITY_CORE_ERROR_REASON_MDOC_MALFORMED_ISSUER_SIGNED_ITEM
            }
            MdocInvalidInputReason::EmptyElementValue => {
                Self::IDENTITY_CORE_ERROR_REASON_MDOC_EMPTY_ELEMENT_VALUE
            }
            MdocInvalidInputReason::EmptyRandom => {
                Self::IDENTITY_CORE_ERROR_REASON_MDOC_EMPTY_RANDOM
            }
            MdocInvalidInputReason::InvalidRandomLength => {
                Self::IDENTITY_CORE_ERROR_REASON_MDOC_MALFORMED_ISSUER_SIGNED_ITEM
            }
            MdocInvalidInputReason::IntegerOutOfRange => {
                Self::IDENTITY_CORE_ERROR_REASON_MDOC_INTEGER_OUT_OF_RANGE
            }
            MdocInvalidInputReason::UnsupportedDigestAlgorithm => {
                Self::IDENTITY_CORE_ERROR_REASON_MDOC_UNSUPPORTED_DIGEST_ALGORITHM
            }
            MdocInvalidInputReason::UnsupportedMsoVersion => {
                Self::IDENTITY_CORE_ERROR_REASON_INVALID_INPUT
            }
            MdocInvalidInputReason::InvalidTaggedItem => {
                Self::IDENTITY_CORE_ERROR_REASON_MDOC_INVALID_TAGGED_ITEM
            }
            MdocInvalidInputReason::DocTypeMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_MDOC_DOCTYPE_MISMATCH
            }
            MdocInvalidInputReason::MissingProjectionField
            | MdocInvalidInputReason::MalformedIssuerSignedItem
            | MdocInvalidInputReason::MalformedIssuerSignedDocument => {
                Self::IDENTITY_CORE_ERROR_REASON_MDOC_MALFORMED_ISSUER_SIGNED_ITEM
            }
            MdocInvalidInputReason::MalformedMobileSecurityObject
            | MdocInvalidInputReason::MalformedMsoStatus
            | MdocInvalidInputReason::UnknownMsoStatusMechanism
            | MdocInvalidInputReason::AmbiguousMsoStatusMechanism
            | MdocInvalidInputReason::DuplicateMsoStatusMember
            | MdocInvalidInputReason::UnknownMsoStatusMember
            | MdocInvalidInputReason::InvalidMsoStatusExtension
            | MdocInvalidInputReason::TooManyMsoStatusExtensions
            | MdocInvalidInputReason::MsoStatusExtensionTooLong
            | MdocInvalidInputReason::InvalidMsoStatusListIndex
            | MdocInvalidInputReason::InvalidMsoStatusUri
            | MdocInvalidInputReason::EmptyMsoStatusUri
            | MdocInvalidInputReason::MsoStatusUriTooLong
            | MdocInvalidInputReason::EmptyMsoStatusIdentifier
            | MdocInvalidInputReason::InvalidMsoStatusIdentifier
            | MdocInvalidInputReason::MsoStatusIdentifierTooLong
            | MdocInvalidInputReason::InvalidMsoStatusCertificate
            | MdocInvalidInputReason::MsoStatusCertificateTooLong => {
                Self::IDENTITY_CORE_ERROR_REASON_MDOC_MALFORMED_MOBILE_SECURITY_OBJECT
            }
            MdocInvalidInputReason::MalformedDeviceResponse => {
                Self::IDENTITY_CORE_ERROR_REASON_MDOC_MALFORMED_DEVICE_RESPONSE
            }
            MdocInvalidInputReason::UnsupportedDeviceResponseVersion => {
                Self::IDENTITY_CORE_ERROR_REASON_MDOC_UNSUPPORTED_DEVICE_RESPONSE_VERSION
            }
            MdocInvalidInputReason::InvalidDeviceResponseStatus => {
                Self::IDENTITY_CORE_ERROR_REASON_MDOC_INVALID_DEVICE_RESPONSE_STATUS
            }
            MdocInvalidInputReason::InvalidDeviceNameSpaces => {
                Self::IDENTITY_CORE_ERROR_REASON_MDOC_INVALID_DEVICE_NAMESPACES
            }
            MdocInvalidInputReason::InvalidDeviceAuthentication => {
                Self::IDENTITY_CORE_ERROR_REASON_MDOC_INVALID_DEVICE_AUTHENTICATION
            }
            MdocInvalidInputReason::DeviceKeyAlgorithmMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_MDOC_INVALID_DEVICE_AUTH
            }
            MdocInvalidInputReason::InvalidSessionTranscript => {
                Self::IDENTITY_CORE_ERROR_REASON_MDOC_INVALID_SESSION_TRANSCRIPT
            }
            MdocInvalidInputReason::MissingDisclosedElement => {
                Self::IDENTITY_CORE_ERROR_REASON_MDOC_MISSING_DISCLOSED_ELEMENT
            }
        }
    }
}

impl From<MdocEnvelopeError> for IdentityCoreErrorReason {
    fn from(error: MdocEnvelopeError) -> Self {
        match error {
            MdocEnvelopeError::Upstream(failure) => failure.context(),
            MdocEnvelopeError::InvalidInput(reason) => reason.into(),
            MdocEnvelopeError::InvalidSignature => {
                Self::IDENTITY_CORE_ERROR_REASON_MDOC_INVALID_ISSUER_AUTH
            }
            MdocEnvelopeError::InvalidDeviceSignature => {
                Self::IDENTITY_CORE_ERROR_REASON_MDOC_INVALID_DEVICE_AUTH
            }
            MdocEnvelopeError::InvalidDigest => Self::IDENTITY_CORE_ERROR_REASON_INVALID_PROOF,
            MdocEnvelopeError::Expired => Self::IDENTITY_CORE_ERROR_REASON_INVALID_STATE,
            MdocEnvelopeError::UnsupportedOperation => {
                Self::IDENTITY_CORE_ERROR_REASON_UNSUPPORTED_FORMAT
            }
            MdocEnvelopeError::Cbor => Self::IDENTITY_CORE_ERROR_REASON_INVALID_ENCODING,
            MdocEnvelopeError::RandomnessUnavailable => {
                Self::IDENTITY_CORE_ERROR_REASON_INVALID_STATE
            }
            MdocEnvelopeError::Signing => Self::IDENTITY_CORE_ERROR_REASON_INVALID_SIGNATURE,
        }
    }
}

#[cfg(test)]
#[path = "error_proto_error_tests.rs"]
mod proto_error_tests;
