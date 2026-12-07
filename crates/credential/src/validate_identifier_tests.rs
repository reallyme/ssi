// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{valid_issuer_identifier, valid_subject_identifier};
use crate::{CredentialSubjectIdentifier, IssuerIdentifier};

#[test]
fn populated_issuer_and_subject_identifiers_are_validated_independently() {
    assert!(valid_issuer_identifier(&IssuerIdentifier::Did(
        "did:test:issuer".into()
    )));
    assert!(valid_subject_identifier(
        &CredentialSubjectIdentifier::OpaqueIdentifier("subject".into())
    ));
    assert!(!valid_issuer_identifier(&IssuerIdentifier::Did(
        String::new()
    )));
    assert!(!valid_subject_identifier(
        &CredentialSubjectIdentifier::OpaqueIdentifier(String::new())
    ));
}
