// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::model::{
    TokenStatusBits, TokenStatusListError, TokenStatusListInvalidReason, VerifiedTokenStatusList,
};

/// Protected media type for an ISO mdoc identifier-list CWT.
pub const IDENTIFIER_LIST_CWT_MEDIA_TYPE: &str = "application/identifierlist+cwt";
/// Maximum revoked identifiers retained in one authenticated list.
pub const MAX_IDENTIFIER_LIST_ENTRIES: usize = 4_096;
/// Maximum byte length of an individual revocation identifier.
pub const MAX_IDENTIFIER_LIST_IDENTIFIER_BYTES: usize = 256;
/// Maximum entries in each identifier's opaque metadata map.
pub const MAX_IDENTIFIER_LIST_METADATA_ENTRIES: usize = 32;

/// Retrieval outcome supplied by the transport owner; this crate performs no I/O.
/// The available bytes borrow the caller's protected input owner.
#[non_exhaustive]
pub enum RetrievedStatusCwt<'a> {
    /// A retrieved token, still untrusted until verification succeeds.
    Available(&'a [u8]),
    /// Retrieval failed; absence of a resource is never an active-status result.
    Unavailable,
}

impl<'a, T: AsRef<[u8]> + ?Sized> From<&'a T> for RetrievedStatusCwt<'a> {
    fn from(value: &'a T) -> Self {
        Self::Available(value.as_ref())
    }
}

impl<'a> RetrievedStatusCwt<'a> {
    pub(super) fn bytes(self) -> Result<&'a [u8], TokenStatusListError> {
        match self {
            Self::Available(bytes) => Ok(bytes),
            Self::Unavailable => Err(TokenStatusListError::RetrievalUnavailable),
        }
    }
}

/// Authenticated binary revocation decision, independent of transport failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RevocationStatus {
    /// The authenticated list marks the indexed credential active, or omits its identifier.
    Active,
    /// The authenticated list marks the indexed credential revoked, or includes its identifier.
    Revoked,
}

/// Authenticated identifier list bound to the exact signed payload.
/// Identifiers and opaque metadata stay in this protected owner instead of being copied.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct VerifiedIdentifierList {
    pub(super) payload: Zeroizing<Vec<u8>>,
    pub(super) subject: Zeroizing<String>,
    pub(super) issued_at: u64,
    pub(super) expires_at: u64,
    pub(super) ttl: Option<u64>,
    pub(super) identifier_count: usize,
}

impl VerifiedIdentifierList {
    /// Authenticated publication URI.
    pub fn subject(&self) -> &str {
        &self.subject
    }
    /// Authenticated issuance time in Unix seconds.
    pub fn issued_at(&self) -> u64 {
        self.issued_at
    }
    /// Mandatory authenticated expiry time in Unix seconds.
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
    /// Optional authenticated freshness limit in seconds.
    pub fn ttl(&self) -> Option<u64> {
        self.ttl
    }
    /// Number of revoked identifiers in the authenticated map.
    pub fn identifier_count(&self) -> usize {
        self.identifier_count
    }
    /// Exact authenticated CWT payload, including each identifier's metadata.
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
    /// Presence in the authenticated map means revoked; absence means active.
    pub fn status(&self, identifier: &[u8]) -> Result<RevocationStatus, TokenStatusListError> {
        super::verify_identifier_cwt::identifier_status(&self.payload, identifier)
    }
}

impl core::fmt::Debug for VerifiedIdentifierList {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("VerifiedIdentifierList([REDACTED])")
    }
}

impl VerifiedTokenStatusList {
    /// Read a binary ISO mdoc revocation result using the authenticated bit width.
    pub fn revocation_status(
        &self,
        index: usize,
    ) -> Result<RevocationStatus, TokenStatusListError> {
        if self.claims.status_list.bits != TokenStatusBits::One.width() {
            return Err(TokenStatusListError::InvalidInput(
                TokenStatusListInvalidReason::InvalidBits,
            ));
        }
        match self.status(index)? {
            super::model::TokenStatusValue::Valid => Ok(RevocationStatus::Active),
            super::model::TokenStatusValue::Invalid => Ok(RevocationStatus::Revoked),
            _ => Err(TokenStatusListError::InvalidInput(
                TokenStatusListInvalidReason::UnsupportedStatusValue,
            )),
        }
    }
}
