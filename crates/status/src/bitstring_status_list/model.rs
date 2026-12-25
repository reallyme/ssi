// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use reallyme_ssi_proto::upstream_failure::UpstreamFailure;
use thiserror::Error;
use time::OffsetDateTime;
use url::Url;
use zeroize::Zeroizing;

include!("generated/model_models_api.rs");

include!("generated/model_result_api.rs");

include!("generated/model_providers_api.rs");

impl<'a> From<&'a str> for BitstringStatusPurpose<'a> {
    fn from(value: &'a str) -> Self {
        match value {
            "revocation" => Self::Revocation,
            "suspension" => Self::Suspension,
            "refresh" => Self::Refresh,
            "message" => Self::Message,
            other => Self::Other(other),
        }
    }
}

include!("generated/model_methods_api.rs");

impl<'a> VerifiedBitstringStatus<'a> {
    const fn purpose_impl(&self) -> BitstringStatusPurpose<'a> {
        self.purpose
    }

    const fn status_impl(&self) -> u8 {
        self.status
    }

    const fn valid_impl(&self) -> bool {
        self.status == 0
    }

    const fn freshness_impl(&self) -> Option<BitstringStatusListFreshness> {
        self.freshness
    }

    fn message_impl(&self) -> Option<&str> {
        self.message.as_ref().map(|message| message.as_str())
    }
}

impl From<BitstringCredentialProofError> for IdentityCoreErrorReason {
    fn from(error: BitstringCredentialProofError) -> Self {
        match error {
            BitstringCredentialProofError::UntrustedCredential => {
                Self::IDENTITY_CORE_ERROR_REASON_TOKEN_STATUS_LIST_AUTHENTICATION
            }
            BitstringCredentialProofError::MalformedCredential => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_INVALID_EVIDENCE
            }
            BitstringCredentialProofError::Upstream(failure) => failure.context(),
        }
    }
}

impl From<BitstringStatusListError> for IdentityCoreErrorReason {
    fn from(error: BitstringStatusListError) -> Self {
        match error {
            BitstringStatusListError::Credential(reason) => reason.into(),
            BitstringStatusListError::Status(reason) => reason.into(),
        }
    }
}

impl From<BitstringStatusInvalidReason> for IdentityCoreErrorReason {
    fn from(reason: BitstringStatusInvalidReason) -> Self {
        match reason {
            BitstringStatusInvalidReason::CredentialTooLarge
            | BitstringStatusInvalidReason::BitstringTooLarge => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_TOO_LARGE
            }
            BitstringStatusInvalidReason::MalformedEntry
            | BitstringStatusInvalidReason::MalformedPurposes
            | BitstringStatusInvalidReason::MalformedMessages
            | BitstringStatusInvalidReason::MessageMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_INVALID_EVIDENCE
            }
            BitstringStatusInvalidReason::ReferenceMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_POINTER_MISMATCH
            }
            BitstringStatusInvalidReason::PurposeMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_UNSUPPORTED_PURPOSE
            }
            BitstringStatusInvalidReason::UnsupportedSize
            | BitstringStatusInvalidReason::SizeMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_TOKEN_STATUS_LIST_INVALID_BITS
            }
            BitstringStatusInvalidReason::MalformedBitstring => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_INVALID_ENCODED_LIST
            }
            BitstringStatusInvalidReason::ListTooShort => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_INVALID_LENGTH
            }
            BitstringStatusInvalidReason::IndexOutOfRange => {
                Self::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_INVALID_INDEX
            }
        }
    }
}
