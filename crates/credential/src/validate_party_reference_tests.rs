// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{validate_party_reference, PartyReferenceContext};
use crate::{CredentialError, CredentialInvalidReason, PartyReference};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;

#[test]
fn absent_reference_is_limited_to_the_credential_subject_identifier() {
    assert_eq!(
        (validate_party_reference(&PartyReference::Absent, PartyReferenceContext::Issuer))
            .err()
            .map(IdentityReason::from),
        Some(IdentityReason::from(CredentialError::InvalidInput(
            CredentialInvalidReason::InvalidIssuerId,
        ))),
    );
    assert!(validate_party_reference(
        &PartyReference::Absent,
        PartyReferenceContext::CredentialSubject,
    )
    .is_ok());
}
