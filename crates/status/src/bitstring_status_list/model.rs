// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use reallyme_ssi_proto::upstream_failure::UpstreamFailure;
use thiserror::Error;
use time::OffsetDateTime;
use url::Url;
use zeroize::Zeroizing;

/// One status entry projected from an authenticated credential.
///
/// The caller must verify the containing credential and its issuer before
/// supplying the entry. The projection must come from a
/// `BitstringStatusListEntry` and preserve the signed field values.
pub struct BitstringStatusListEntry<'a> {
    /// The signed `statusListCredential` URL.
    pub list_url: &'a Url,
    /// The signed `statusPurpose` label.
    pub purpose: &'a str,
    /// The signed decimal `statusListIndex`.
    pub index: &'a str,
    /// The signed width in bits, when supplied.
    pub status_size: Option<u8>,
    /// The signed status message table, when supplied.
    pub messages: Option<&'a [BitstringStatusMessage]>,
}

/// Status claims returned only after proof, issuer and VC data-model validation.
pub struct AuthenticatedBitstringStatusList {
    /// Signed credential ID, if provided by the issuer.
    pub id: Option<Zeroizing<String>>,
    /// Signed purpose labels from the status list subject.
    pub purposes: Vec<Zeroizing<String>>,
    /// Signed subject width in bits, if present.
    pub status_size: Option<u8>,
    /// Signed subject status messages, when provided.
    pub messages: Option<Vec<BitstringStatusMessage>>,
    /// Signed multibase-encoded GZIP status list.
    pub encoded_list: Zeroizing<String>,
}

/// Signed cache metadata from a status-list credential with a validated deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BitstringStatusListFreshness {
    /// Exclusive deadline from the signed `validUntil`, with nanosecond precision.
    pub valid_until: OffsetDateTime,
    /// Signed refresh interval in milliseconds. Zero requests immediate refresh.
    /// Absence leaves refresh timing to the caller.
    pub ttl_millis: Option<u64>,
}

/// One signed message keyed by its numeric status code.
pub struct BitstringStatusMessage {
    /// The numeric value decoded from the W3C `0x`-prefixed status code.
    pub status: u8,
    /// The issuer-provided diagnostic message.
    pub message: Zeroizing<String>,
}

/// Failure to authenticate or project a W3C status-list credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum BitstringCredentialProofError {
    /// A proof failed, the issuer lacked authority, or the credential was not valid at the chosen time.
    #[error("status credential proof or trust validation failed")]
    UntrustedCredential,
    /// The authenticated credential or its status list subject was malformed.
    #[error("malformed status credential")]
    MalformedCredential,
    /// A cryptographic provider rejected the key or secured credential.
    #[error("status credential cryptographic verification failed")]
    Upstream(UpstreamFailure),
}

/// A trusted adapter for the list credential's securing mechanism.
pub trait BitstringStatusListProofVerifier {
    /// Verify all proofs on these exact bytes and check the issuer's authority
    /// for `list_url`, the VC validity period, and VC data-model conformance.
    /// Require the `BitstringStatusListCredential` and `BitstringStatusList`
    /// types before projecting fields from that same authenticated credential.
    /// Adapters must reject ambiguous field values and perform bounded parsing.
    fn verify_status_list_credential(
        &self,
        list_url: &Url,
        secured_credential: &[u8],
    ) -> Result<AuthenticatedBitstringStatusList, BitstringCredentialProofError>;

    /// Verify the list and optionally report freshness from the same signed payload.
    ///
    /// Return metadata only when the adapter has validated the signed deadline
    /// against trusted time. A refresh interval cannot extend that deadline.
    /// The default preserves adapters that only expose the status claims.
    fn verify_status_list_credential_with_freshness(
        &self,
        list_url: &Url,
        secured_credential: &[u8],
    ) -> Result<
        (
            AuthenticatedBitstringStatusList,
            Option<BitstringStatusListFreshness>,
        ),
        BitstringCredentialProofError,
    > {
        self.verify_status_list_credential(list_url, secured_credential)
            .map(|list| (list, None))
    }
}

/// W3C status purpose, including issuer-defined extensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BitstringStatusPurpose<'a> {
    /// The credential has been irrevocably cancelled when the status is set.
    Revocation,
    /// The credential has been temporarily suspended when the status is set.
    Suspension,
    /// The issuer has made a refreshed credential available when the status is set.
    Refresh,
    /// The issuer has supplied a diagnostic message for the status code.
    Message,
    /// An extension purpose whose interpretation belongs to the application.
    Other(&'a str),
}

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

/// The authenticated result for a single entry.
pub struct VerifiedBitstringStatus<'a> {
    pub(super) purpose: BitstringStatusPurpose<'a>,
    pub(super) status: u8,
    pub(super) message: Option<Zeroizing<String>>,
    pub(super) freshness: Option<BitstringStatusListFreshness>,
}

impl<'a> VerifiedBitstringStatus<'a> {
    /// The purpose asserted by both the entry and the list.
    #[must_use]
    pub const fn purpose(&self) -> BitstringStatusPurpose<'a> {
        self.purpose
    }

    /// The exact status code extracted from the list.
    #[must_use]
    pub const fn status(&self) -> u8 {
        self.status
    }

    /// The W3C algorithm's validity flag, which is true when the code is zero.
    /// Applications interpret this flag in conjunction with the purpose.
    #[must_use]
    pub const fn valid(&self) -> bool {
        self.status == 0
    }

    /// The list's authenticated deadline and optional refresh interval, when
    /// provided by the proof verifier.
    #[must_use]
    pub const fn freshness(&self) -> Option<BitstringStatusListFreshness> {
        self.freshness
    }

    /// The issuer's diagnostic message, returned only for the message purpose.
    #[must_use]
    pub fn message(&self) -> Option<&str> {
        self.message.as_ref().map(|message| message.as_str())
    }
}

/// Verification failure without any credential data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum BitstringStatusListError {
    /// The secured list credential failed authentication or projection.
    #[error(transparent)]
    Credential(#[from] BitstringCredentialProofError),
    /// A W3C list or entry constraint failed.
    #[error(transparent)]
    Status(#[from] BitstringStatusInvalidReason),
}

/// Specific reason for rejecting a W3C status entry or list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum BitstringStatusInvalidReason {
    /// The supplied response exceeds the credential input limit.
    #[error("status list credential exceeds input limit")]
    CredentialTooLarge,
    /// The supplied entry has an invalid purpose, URL, or index encoding.
    #[error("malformed bitstring status entry")]
    MalformedEntry,
    /// The caller's retrieval URL or the signed list ID differs from the signed entry reference.
    #[error("status list reference mismatch")]
    ReferenceMismatch,
    /// The signed list declares invalid purposes.
    #[error("malformed bitstring status purposes")]
    MalformedPurposes,
    /// The list does not assert the purpose specified by the entry.
    #[error("status list purpose mismatch")]
    PurposeMismatch,
    /// The entry or list specifies a width outside the supported profile.
    #[error("unsupported bitstring status size")]
    UnsupportedSize,
    /// The signed list and entry sizes disagree, or a required size is missing.
    #[error("bitstring status size mismatch or missing")]
    SizeMismatch,
    /// A required message table is absent, incomplete, duplicated, or oversized.
    #[error("invalid bitstring status messages")]
    MalformedMessages,
    /// An explicit entry diagnostic differs from the authenticated list diagnostic.
    #[error("bitstring status message mismatch")]
    MessageMismatch,
    /// Multibase or GZIP decoding failed.
    #[error("malformed encoded status bitstring")]
    MalformedBitstring,
    /// The compressed or expanded bitstring exceeded its processing limit.
    #[error("status bitstring exceeds processing limit")]
    BitstringTooLarge,
    /// The list contains fewer entries than the W3C privacy floor.
    #[error("status bitstring contains too few entries")]
    ListTooShort,
    /// The entry index does not refer to a complete value in this list.
    #[error("status list index out of range")]
    IndexOutOfRange,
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
