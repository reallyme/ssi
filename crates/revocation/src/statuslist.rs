// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::StatusCheckError;
use reallyme_credential_status::{
    verify_status, CredentialStatusError, StatusList, StatusListVerifier,
};

include!("generated/statuslist_domain_api.rs");

include!("generated/statuslist_methods_api.rs");

impl<'a> StatusListChecker<'a> {
    const fn new_impl(
        list: &'a StatusList,
        index: u64,
        verifier: &'a dyn StatusListVerifier,
    ) -> Self {
        Self {
            list,
            index,
            verifier,
        }
    }

    fn check_credential_impl(&self, now_unix: u64) -> Result<(), StatusCheckError> {
        verify_status(self.list, self.index, now_unix, self.verifier).map_err(map_status_error)
    }
}

fn map_status_error(error: CredentialStatusError) -> StatusCheckError {
    match error {
        CredentialStatusError::Revoked => StatusCheckError::Revoked,
        CredentialStatusError::Suspended => StatusCheckError::Suspended,
        CredentialStatusError::Expired => StatusCheckError::Expired,
        CredentialStatusError::NotYetValid => StatusCheckError::NotYetValid,
        CredentialStatusError::InvalidSignature => StatusCheckError::InvalidSignature,
        CredentialStatusError::InvalidInput(reason) => match reason {
            reallyme_credential_status::CredentialStatusInvalidReason::InvalidIndex => {
                StatusCheckError::InvalidIndex
            }
            reallyme_credential_status::CredentialStatusInvalidReason::InvalidEncodedList
            | reallyme_credential_status::CredentialStatusInvalidReason::InvalidLength
            | reallyme_credential_status::CredentialStatusInvalidReason::TooLarge
            | reallyme_credential_status::CredentialStatusInvalidReason::InvalidTimeWindow
            | reallyme_credential_status::CredentialStatusInvalidReason::EmptyIssuer
            | reallyme_credential_status::CredentialStatusInvalidReason::UnsupportedPurpose
            | reallyme_credential_status::CredentialStatusInvalidReason::PayloadEncoding => {
                StatusCheckError::InvalidList
            }
            reallyme_credential_status::CredentialStatusInvalidReason::InvalidSignatureMetadata => {
                StatusCheckError::InvalidSignature
            }
            _ => StatusCheckError::InvalidList,
        },
        _ => StatusCheckError::InvalidList,
    }
}
