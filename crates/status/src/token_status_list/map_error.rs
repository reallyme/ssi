// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{TokenStatusListError, TokenStatusListInvalidReason};

use reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

impl From<TokenStatusListInvalidReason> for IdentityCoreErrorReason {
    fn from(error: TokenStatusListInvalidReason) -> Self {
        match error {
            TokenStatusListInvalidReason::UnsupportedProfile => {
                Self::IDENTITY_CORE_ERROR_REASON_TOKEN_STATUS_LIST_UNSUPPORTED_PROFILE
            }
            TokenStatusListInvalidReason::InvalidUri => {
                Self::IDENTITY_CORE_ERROR_REASON_TOKEN_STATUS_LIST_INVALID_URI
            }
            TokenStatusListInvalidReason::InvalidBits => {
                Self::IDENTITY_CORE_ERROR_REASON_TOKEN_STATUS_LIST_INVALID_BITS
            }
            TokenStatusListInvalidReason::StatusValueOutOfRange => {
                Self::IDENTITY_CORE_ERROR_REASON_TOKEN_STATUS_LIST_STATUS_VALUE_OUT_OF_RANGE
            }
            TokenStatusListInvalidReason::UnsupportedStatusValue => {
                Self::IDENTITY_CORE_ERROR_REASON_TOKEN_STATUS_LIST_UNSUPPORTED_STATUS_VALUE
            }
            TokenStatusListInvalidReason::InvalidLength => {
                Self::IDENTITY_CORE_ERROR_REASON_TOKEN_STATUS_LIST_INVALID_LENGTH
            }
            TokenStatusListInvalidReason::InvalidIndex => {
                Self::IDENTITY_CORE_ERROR_REASON_TOKEN_STATUS_LIST_INVALID_INDEX
            }
            TokenStatusListInvalidReason::InvalidTimeClaims => {
                Self::IDENTITY_CORE_ERROR_REASON_TOKEN_STATUS_LIST_INVALID_TIME_CLAIMS
            }
            TokenStatusListInvalidReason::InvalidCompressedList => {
                Self::IDENTITY_CORE_ERROR_REASON_TOKEN_STATUS_LIST_INVALID_COMPRESSED_LIST
            }
            TokenStatusListInvalidReason::InvalidCwtClaims => {
                Self::IDENTITY_CORE_ERROR_REASON_TOKEN_STATUS_LIST_INVALID_CWT_CLAIMS
            }
            TokenStatusListInvalidReason::InvalidIdentifier => {
                Self::IDENTITY_CORE_ERROR_REASON_TOKEN_STATUS_LIST_INVALID_IDENTIFIER
            }
        }
    }
}

impl From<TokenStatusListInvalidReason> for IdentityStackError {
    fn from(error: TokenStatusListInvalidReason) -> Self {
        IdentityCoreErrorReason::from(error).into()
    }
}

impl From<TokenStatusListError> for IdentityCoreErrorReason {
    fn from(error: TokenStatusListError) -> Self {
        match error {
            TokenStatusListError::Upstream(failure) => failure.context(),
            TokenStatusListError::InvalidInput(reason) => reason.into(),
            TokenStatusListError::Encoding => {
                Self::IDENTITY_CORE_ERROR_REASON_TOKEN_STATUS_LIST_ENCODING
            }
            TokenStatusListError::Authentication => {
                Self::IDENTITY_CORE_ERROR_REASON_TOKEN_STATUS_LIST_AUTHENTICATION
            }
            TokenStatusListError::Expired => {
                Self::IDENTITY_CORE_ERROR_REASON_TOKEN_STATUS_LIST_EXPIRED
            }
            TokenStatusListError::Stale => Self::IDENTITY_CORE_ERROR_REASON_TOKEN_STATUS_LIST_STALE,
            TokenStatusListError::RetrievalUnavailable => {
                Self::IDENTITY_CORE_ERROR_REASON_TOKEN_STATUS_LIST_RETRIEVAL_UNAVAILABLE
            }
            TokenStatusListError::NotYetValid => {
                Self::IDENTITY_CORE_ERROR_REASON_TOKEN_STATUS_LIST_NOT_YET_VALID
            }
            TokenStatusListError::SubjectMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_TOKEN_STATUS_LIST_SUBJECT_MISMATCH
            }
            TokenStatusListError::InvalidCertificateChain => {
                Self::IDENTITY_CORE_ERROR_REASON_TOKEN_STATUS_LIST_INVALID_CERTIFICATE_CHAIN
            }
            TokenStatusListError::CertificatePathRejected => {
                Self::IDENTITY_CORE_ERROR_REASON_TOKEN_STATUS_LIST_CERTIFICATE_PATH_REJECTED
            }
            TokenStatusListError::InvalidCertificateKey => {
                Self::IDENTITY_CORE_ERROR_REASON_TOKEN_STATUS_LIST_INVALID_CERTIFICATE_KEY
            }
        }
    }
}
