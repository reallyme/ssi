// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::model::{
    TokenStatusBits, TokenStatusListError, TokenStatusListInvalidReason, VerifiedTokenStatusList,
};

include!("generated/certificate_list_model_symbols_api.rs");

include!("generated/certificate_list_model_models_api.rs");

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

include!("generated/certificate_list_model_methods_api.rs");

impl VerifiedIdentifierList {
    fn subject_impl(&self) -> &str {
        &self.subject
    }
    fn issued_at_impl(&self) -> u64 {
        self.issued_at
    }
    fn expires_at_impl(&self) -> u64 {
        self.expires_at
    }
    fn ttl_impl(&self) -> Option<u64> {
        self.ttl
    }
    fn identifier_count_impl(&self) -> usize {
        self.identifier_count
    }
    fn payload_impl(&self) -> &[u8] {
        &self.payload
    }
    fn status_impl(&self, identifier: &[u8]) -> Result<RevocationStatus, TokenStatusListError> {
        super::verify_identifier_cwt::identifier_status(&self.payload, identifier)
    }
}

impl core::fmt::Debug for VerifiedIdentifierList {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("VerifiedIdentifierList([REDACTED])")
    }
}

impl VerifiedTokenStatusList {
    fn revocation_status_impl(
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
