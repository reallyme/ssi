// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::unwrap_used)]

use reallyme_ssi_proto::generated::proto::identity::eudi::v1::{
    AuthorizeWalletPseudonym, WalletPseudonymUse,
};

use super::{authorize_wallet_pseudonym, WalletPseudonymAuthorizationError as Error};

const PARTY: &str = "https://rp.example";
const PSEUDONYM: &[u8] = b"wallet-allocation-rp-01";

fn request() -> AuthorizeWalletPseudonym {
    AuthorizeWalletPseudonym::default()
        .with_authenticated_relying_party_id(PARTY)
        .with_allocated_relying_party_id(PARTY)
        .with_pseudonym(PSEUDONYM.to_vec())
        .with_requested_use(WalletPseudonymUse::RelyingPartyIdentifier)
}

#[test]
fn grants_pseudonym_use_only_for_its_allocated_authenticated_relying_party() {
    let receipt = authorize_wallet_pseudonym(&request()).unwrap();
    assert_eq!(receipt.relying_party_id.as_ref(), PARTY);
    assert_eq!(receipt.pseudonym.as_slice(), PSEUDONYM);
    let different_recipient =
        request().with_authenticated_relying_party_id("https://other.example");
    assert_eq!(
        authorize_wallet_pseudonym(&different_recipient),
        Err(Error::WrongRelyingParty)
    );
}

#[test]
fn rejects_pseudonym_as_legal_identity_or_for_an_unspecified_purpose() {
    assert_eq!(
        authorize_wallet_pseudonym(
            &request().with_requested_use(WalletPseudonymUse::LegalIdentification)
        ),
        Err(Error::LegalIdentificationRequired)
    );
    assert_eq!(
        authorize_wallet_pseudonym(&request().with_requested_use(WalletPseudonymUse::Unspecified)),
        Err(Error::InvalidPurpose)
    );
    assert_eq!(
        authorize_wallet_pseudonym(&request().with_pseudonym(Vec::new())),
        Err(Error::InvalidAllocation)
    );
}
