// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::identity::eudi::v1::{
    AuthorizeWalletPseudonym, AuthorizedWalletPseudonym, WalletPseudonymUse,
};
use thiserror::Error;

use crate::{validate_relying_party_pseudonym, RelyingPartyPseudonymBinding};

include!("generated/authorize_wallet_pseudonym_models_api.rs");

include!("generated/authorize_wallet_pseudonym_operations_api.rs");

fn authorize_wallet_pseudonym_impl(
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
