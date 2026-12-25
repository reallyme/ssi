// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_credential_claims::{
    CredentialAlgorithm, PublicKeyRepresentation, RawPublicKeySerialization,
};

use crate::{
    validate_issuer_identifier, validate_subject_identifier, CredentialError,
    CredentialInvalidReason, CredentialSubjectIdentifier, IssuerIdentifier, PublicKeyIdentity,
    X509SubjectReference,
};

#[test]
fn populated_issuer_and_subject_identifiers_are_validated_independently() {
    let certificate = X509SubjectReference::CertificateSha256([3; 32]);
    let key = raw_ed25519_key([1; 32]);
    let cases = [
        (
            IssuerIdentifier::Did("did:test:issuer".into()),
            CredentialSubjectIdentifier::Did("did:test:subject/credentials#key".into()),
        ),
        (
            IssuerIdentifier::FederationEntityId("https://issuer.example:443/path".into()),
            CredentialSubjectIdentifier::FederationEntityId("https://subject.example".into()),
        ),
        (
            IssuerIdentifier::OpaqueIdentifier("issuer".into()),
            CredentialSubjectIdentifier::OpaqueIdentifier("subject".into()),
        ),
        (
            IssuerIdentifier::Uri("urn:example:issuer%2F1".into()),
            CredentialSubjectIdentifier::Uri("https://subject.example#subject".into()),
        ),
        (
            IssuerIdentifier::X509Subject(certificate.clone()),
            CredentialSubjectIdentifier::X509Subject(certificate),
        ),
        (
            IssuerIdentifier::PublicKey(key.clone()),
            CredentialSubjectIdentifier::PublicKey(key),
        ),
    ];
    for (issuer, subject) in cases {
        assert_eq!(validate_issuer_identifier(&issuer), Ok(()));
        assert_eq!(validate_subject_identifier(&subject), Ok(()));
    }
}

#[test]
fn standalone_identifier_validation_returns_the_envelope_errors_for_each_role() {
    let malformed_certificate = X509SubjectReference::IssuerAndSerial {
        issuer_name_der: vec![0],
        serial_number: vec![0, 1],
    };
    let malformed_key = raw_ed25519_key([1; 31]);
    let cases = [
        (
            IssuerIdentifier::Did("did:test:".into()),
            CredentialSubjectIdentifier::Did("did:Test:issuer".into()),
        ),
        (
            IssuerIdentifier::FederationEntityId("http://issuer.example".into()),
            CredentialSubjectIdentifier::FederationEntityId(
                "https://subject.example#subject".into(),
            ),
        ),
        (
            IssuerIdentifier::OpaqueIdentifier(String::new()),
            CredentialSubjectIdentifier::OpaqueIdentifier("subject\0".into()),
        ),
        (
            IssuerIdentifier::Uri("/issuer/path".into()),
            CredentialSubjectIdentifier::Uri("urn:example:bad%2Z".into()),
        ),
        (
            IssuerIdentifier::X509Subject(malformed_certificate.clone()),
            CredentialSubjectIdentifier::X509Subject(malformed_certificate),
        ),
        (
            IssuerIdentifier::PublicKey(malformed_key.clone()),
            CredentialSubjectIdentifier::PublicKey(malformed_key),
        ),
    ];
    for (issuer, subject) in cases {
        assert_eq!(
            validate_issuer_identifier(&issuer),
            Err(CredentialError::InvalidInput(
                CredentialInvalidReason::InvalidIssuerId
            ))
        );
        assert_eq!(
            validate_subject_identifier(&subject),
            Err(CredentialError::InvalidInput(
                CredentialInvalidReason::InvalidSubjectId
            ))
        );
    }
}

fn raw_ed25519_key<const N: usize>(key: [u8; N]) -> PublicKeyIdentity {
    PublicKeyIdentity {
        alg: CredentialAlgorithm::Ed25519,
        public_key: PublicKeyRepresentation::Raw {
            serialization: RawPublicKeySerialization::FixedWidth,
            bytes: key.to_vec(),
        },
    }
}
