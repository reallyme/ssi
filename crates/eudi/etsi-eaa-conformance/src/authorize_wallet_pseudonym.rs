// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::identity::eudi::v1::{
    AuthorizeWalletPseudonym, AuthorizedWalletPseudonym, WalletPseudonymUse,
};
use thiserror::Error;

use crate::{validate_relying_party_pseudonym, RelyingPartyPseudonymBinding};

/// Failure to authorize a relying-party-scoped wallet pseudonym.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum WalletPseudonymAuthorizationError {
    /// The previously allocated pseudonym or its scope is malformed.
    #[error("invalid wallet pseudonym allocation")]
    InvalidAllocation,
    /// The requester differs from the relying party named at allocation.
    #[error("wallet pseudonym relying-party mismatch")]
    WrongRelyingParty,
    /// The application requires legal identification.
    #[error("wallet pseudonym cannot satisfy legal identification")]
    LegalIdentificationRequired,
    /// The application did not specify a supported purpose.
    #[error("invalid wallet pseudonym purpose")]
    InvalidPurpose,
}

/// Authorize the use of an existing allocation as a pairwise identifier.
///
/// Obtain the allocation from wallet state and the recipient identifier from
/// the authenticated presentation context.
pub fn authorize_wallet_pseudonym(
    request: &AuthorizeWalletPseudonym,
) -> Result<AuthorizedWalletPseudonym, WalletPseudonymAuthorizationError> {
    use WalletPseudonymAuthorizationError as Error;

    match request.requested_use.as_known() {
        Some(WalletPseudonymUse::RelyingPartyIdentifier) => {}
        Some(WalletPseudonymUse::LegalIdentification) => {
            return Err(Error::LegalIdentificationRequired);
        }
        _ => return Err(Error::InvalidPurpose),
    }

    let relying_party_id = request.allocated_relying_party_id.as_ref();
    let allocation = RelyingPartyPseudonymBinding {
        relying_party_identifier: relying_party_id,
        pseudonym: request.pseudonym.as_slice(),
    };
    validate_relying_party_pseudonym(&allocation, &[]).map_err(|_| Error::InvalidAllocation)?;
    if request.authenticated_relying_party_id.as_ref() != relying_party_id {
        return Err(Error::WrongRelyingParty);
    }

    Ok(AuthorizedWalletPseudonym::default()
        .with_relying_party_id(request.allocated_relying_party_id.clone())
        .with_pseudonym(request.pseudonym.clone()))
}

#[cfg(test)]
#[path = "authorize_wallet_pseudonym_tests.rs"]
mod tests;
