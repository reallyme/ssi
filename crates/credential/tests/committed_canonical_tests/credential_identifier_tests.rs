// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_credential::committed::model::{
    CredentialAlgorithm, CredentialSubjectIdentifier, HolderBinding, IssuerIdentifier,
    KeyAssurance, KeyReference, PublicKeyRef, PublicKeyRepresentation, RawPublicKeySerialization,
};

use super::{p256_key, sample_envelope};

#[test]
#[cfg(feature = "proto")]
fn federation_entity_identifiers_round_trip_as_exact_https_urls() {
    use buffa::Message;
    use reallyme_credential::{credential_envelope_from_proto, credential_envelope_to_proto};
    use reallyme_ssi_proto::generated::proto::identity::credential::v1 as wire;
    use zeroize::Zeroizing;

    let mut envelope = sample_envelope();
    envelope.issuer_identifier =
        IssuerIdentifier::FederationEntityId("HTTPS://AUTHORITY.example:8443/team/%2F/".into());
    envelope.subject.credential_subject_identifier = Some(
        CredentialSubjectIdentifier::FederationEntityId("https://[2001:db8::1]/member".into()),
    );

    let message = credential_envelope_to_proto(&envelope).unwrap();
    let encoded = Zeroizing::new(message.encode_to_vec());
    let decoded = wire::CredentialEnvelope::decode(&mut encoded.as_slice()).unwrap();
    assert_eq!(credential_envelope_from_proto(&decoded).unwrap(), envelope);
}

#[test]
#[cfg(feature = "proto")]
fn generated_credential_boundary_rejects_invalid_federation_entity_identifiers() {
    use buffa::MessageField;
    use reallyme_credential::{
        credential_envelope_from_proto, credential_envelope_to_proto, CredentialError,
        CredentialInvalidReason,
    };
    use reallyme_ssi_proto::generated::proto::identity::credential::v1 as wire;

    let message = credential_envelope_to_proto(&sample_envelope()).unwrap();
    for invalid in [
        "federation-member",
        "http://authority.example",
        "https:///member",
        "https://operator@authority.example",
        "https://authority.example:",
        "https://authority.example:65536",
        "https://authority.example/member?",
        "https://authority.example/member#",
    ] {
        let mut issuer = message.clone();
        issuer.issuer_identifier = MessageField::some(wire::IssuerIdentifier {
            kind: Some(wire::issuer_identifier::Kind::FederationEntityId(
                invalid.into(),
            )),
        });
        assert!(matches!(
            credential_envelope_from_proto(&issuer),
            Err(CredentialError::InvalidInput(
                CredentialInvalidReason::InvalidIssuerId
            ))
        ));

        let mut subject = message.clone();
        subject
            .credential_subject
            .as_option_mut()
            .unwrap()
            .credential_subject_identifier =
            MessageField::some(wire::CredentialSubjectIdentifier {
                kind: Some(
                    wire::credential_subject_identifier::Kind::FederationEntityId(invalid.into()),
                ),
            });
        assert!(matches!(
            credential_envelope_from_proto(&subject),
            Err(CredentialError::InvalidInput(
                CredentialInvalidReason::InvalidSubjectId
            ))
        ));
    }
}

#[test]
#[cfg(feature = "proto")]
fn direct_key_identity_round_trips_without_asserting_third_party_identity() {
    use buffa::Message;
    use reallyme_credential::{
        credential_envelope_from_proto, credential_envelope_to_proto, PublicKeyIdentity,
    };
    use reallyme_crypto::p256::compress_public_key;
    use reallyme_ssi_proto::generated::proto::identity::credential::v1 as wire;
    use zeroize::Zeroizing;

    let mut envelope = sample_envelope();
    let signer = &mut envelope.issuer_signature.verification_key;
    let signer_bytes = reallyme_credential_claims::public_key_bytes(signer).unwrap();
    signer.reference = KeyReference::DirectPublicKey;
    envelope.issuer_identifier = IssuerIdentifier::PublicKey(PublicKeyIdentity {
        alg: signer.alg,
        public_key: PublicKeyRepresentation::Raw {
            serialization: RawPublicKeySerialization::Sec1Compressed,
            bytes: compress_public_key(&signer_bytes).unwrap(),
        },
    });
    let unrelated_holder = p256_key("did:test:holder#key", 1);
    envelope.subject.credential_subject_identifier =
        Some(CredentialSubjectIdentifier::PublicKey(PublicKeyIdentity {
            alg: unrelated_holder.alg,
            public_key: unrelated_holder.public_key.clone(),
        }));

    let proto = credential_envelope_to_proto(&envelope).unwrap();
    let encoded = Zeroizing::new(proto.encode_to_vec());
    let decoded = wire::CredentialEnvelope::decode(&mut encoded.as_slice()).unwrap();
    let restored = credential_envelope_from_proto(&decoded).unwrap();
    assert_eq!(restored, envelope);
    assert_eq!(
        restored.issuer_signature.verification_key.assurance,
        KeyAssurance::None
    );
}

#[test]
#[cfg(feature = "proto")]
fn rejects_substitution_of_another_key_under_a_direct_issuer_identifier() {
    use reallyme_credential::{
        credential_envelope_from_proto, credential_envelope_to_proto, issuer_identifier_to_proto,
        sign_credential_envelope, CredentialError, CredentialIssuerSigner,
        CredentialSignatureReason, PublicKeyIdentity,
    };

    struct Signer(PublicKeyRef);

    impl CredentialIssuerSigner for Signer {
        fn verification_key(&self) -> &PublicKeyRef {
            &self.0
        }

        fn sign_credential_payload(&self, _: &[u8]) -> Result<Vec<u8>, CredentialError> {
            panic!("a mismatched key must fail before calling the signer")
        }
    }

    let mut envelope = sample_envelope();
    let signer = Signer(envelope.issuer_signature.verification_key.clone());
    let mut encoded = credential_envelope_to_proto(&envelope).unwrap();
    let wrong = p256_key("did:test:other#key", 1);
    let identity = IssuerIdentifier::PublicKey(PublicKeyIdentity {
        alg: wrong.alg,
        public_key: wrong.public_key.clone(),
    });
    encoded.issuer_identifier = Some(issuer_identifier_to_proto(&identity)).into();
    assert!(matches!(
        credential_envelope_from_proto(&encoded),
        Err(CredentialError::Signature(
            CredentialSignatureReason::VerificationMethodMismatch
        ))
    ));

    envelope.issuer_identifier = identity;
    let mut before = sample_envelope();
    before.issuer_identifier = envelope.issuer_identifier.clone();
    assert!(matches!(
        sign_credential_envelope(&mut envelope, &signer),
        Err(CredentialError::Signature(
            CredentialSignatureReason::VerificationMethodMismatch
        ))
    ));
    assert_eq!(envelope, before);
}

#[test]
#[cfg(feature = "proto")]
fn verified_direct_key_signature_leaves_identity_trust_unevaluated() {
    use reallyme_credential::{
        sign_credential_envelope, validate_credential_envelope_command,
        verify_credential_issuer_signature, CredentialCheckCode, CredentialCheckName,
        CredentialCheckOutcome, CredentialDecision, CredentialError, CredentialSignatureReason,
        CredentialValidationPolicy, CredentialVerificationContext, DispatchCredentialIssuerSigner,
        DispatchCredentialIssuerVerifier, PublicKeyIdentity,
    };
    use reallyme_crypto::p256::generate_p256_keypair_from_secret_key;
    use zeroize::Zeroizing;

    let (public, private) =
        generate_p256_keypair_from_secret_key(&Zeroizing::new([42; 32])).unwrap();
    let verification_key = PublicKeyRef {
        alg: CredentialAlgorithm::P256,
        reference: KeyReference::DirectPublicKey,
        public_key: PublicKeyRepresentation::Raw {
            serialization: RawPublicKeySerialization::Sec1Compressed,
            bytes: public.clone(),
        },
        assurance: KeyAssurance::None,
    };
    let mut envelope = sample_envelope();
    envelope.issuer_identifier = IssuerIdentifier::PublicKey(PublicKeyIdentity {
        alg: verification_key.alg,
        public_key: verification_key.public_key.clone(),
    });
    sign_credential_envelope(
        &mut envelope,
        &DispatchCredentialIssuerSigner {
            private_key: &private,
            verification_key: &verification_key,
        },
    )
    .unwrap();

    let (different_public, _) =
        generate_p256_keypair_from_secret_key(&Zeroizing::new([43; 32])).unwrap();
    assert!(matches!(
        verify_credential_issuer_signature(
            &envelope,
            &DispatchCredentialIssuerVerifier {
                public_key: &different_public,
                expected_verification_key: &verification_key,
            },
        ),
        Err(CredentialError::Signature(
            CredentialSignatureReason::VerificationMethodMismatch
        ))
    ));
    let result = validate_credential_envelope_command(
        envelope,
        None,
        Some(&DispatchCredentialIssuerVerifier {
            public_key: &public,
            expected_verification_key: &verification_key,
        }),
        CredentialVerificationContext {
            now_unix: 1_750_000_000,
            audience: None,
            nonce: None,
        },
        CredentialValidationPolicy {
            require_trust_chain: true,
            require_status: false,
            ..Default::default()
        },
        Vec::new(),
    );
    assert!(result.checks.iter().any(|check| {
        check.name == CredentialCheckName::Signature
            && check.outcome == CredentialCheckOutcome::Pass
    }));
    assert!(result.checks.iter().any(|check| {
        check.name == CredentialCheckName::TrustChain
            && check.outcome == CredentialCheckOutcome::Indeterminate
            && check.code == CredentialCheckCode::EvidenceRequired
    }));
    assert_eq!(result.decision, CredentialDecision::Indeterminate);
}

#[test]
#[cfg(feature = "proto")]
fn committed_credential_preserves_every_selected_issuer_and_subject_identifier_kind() {
    use buffa::Message;
    use reallyme_credential::{
        credential_envelope_from_proto, credential_envelope_to_proto, PublicKeyIdentity,
        X509SubjectReference,
    };
    use reallyme_ssi_proto::generated::proto::identity::credential::v1 as wire;
    use zeroize::Zeroizing;

    let issuer_key = p256_key("did:test:issuer#key-1", 2);
    let subject_key = p256_key("did:test:subject#key-1", 1);
    let certificate = include_bytes!("../fixtures/x509-issuer/p256.der");
    let alternative = include_bytes!("../fixtures/x509-issuer/p256-alternate.der");
    let formats = [
        (
            IssuerIdentifier::Did("did:web:issuer.example".into()),
            CredentialSubjectIdentifier::Did("did:web:subject.example".into()),
        ),
        (
            IssuerIdentifier::X509Subject(X509SubjectReference::CertificateSha256(
                *reallyme_crypto::sha2::digest(certificate).as_bytes(),
            )),
            CredentialSubjectIdentifier::X509Subject(
                X509SubjectReference::ValidatedCertificateDer(alternative.to_vec()),
            ),
        ),
        (
            IssuerIdentifier::PublicKey(PublicKeyIdentity {
                alg: issuer_key.alg,
                public_key: issuer_key.public_key.clone(),
            }),
            CredentialSubjectIdentifier::PublicKey(PublicKeyIdentity {
                alg: subject_key.alg,
                public_key: subject_key.public_key.clone(),
            }),
        ),
        (
            IssuerIdentifier::FederationEntityId("https://issuer.example/tenant".into()),
            CredentialSubjectIdentifier::FederationEntityId(
                "https://subject.example/member".into(),
            ),
        ),
        (
            IssuerIdentifier::OpaqueIdentifier("profile-issuer".into()),
            CredentialSubjectIdentifier::OpaqueIdentifier("profile-subject".into()),
        ),
        (
            IssuerIdentifier::Uri("urn:example:issuer".into()),
            CredentialSubjectIdentifier::Uri("urn:example:subject".into()),
        ),
    ];
    for (issuer, subject) in formats {
        let mut envelope = sample_envelope();
        envelope.issuer_identifier = issuer;
        envelope.subject.credential_subject_identifier = Some(subject);
        let proto = credential_envelope_to_proto(&envelope).unwrap();
        let bytes = Zeroizing::new(proto.encode_to_vec());
        let decoded = wire::CredentialEnvelope::decode(&mut bytes.as_slice()).unwrap();
        let result = credential_envelope_from_proto(&decoded).unwrap();
        assert_eq!(result, envelope);
        assert_eq!(
            result.issuer_signature.verification_key.reference,
            issuer_key.reference
        );
        assert_eq!(
            result.subject.holder_binding,
            HolderBinding::CryptographicKey(subject_key.clone())
        );
    }
}

#[test]
#[cfg(feature = "proto")]
fn present_credential_subject_identifier_requires_a_selected_family() {
    use reallyme_credential::{
        credential_envelope_from_proto, credential_envelope_to_proto, CredentialError,
        CredentialInvalidReason,
    };
    use reallyme_ssi_proto::generated::proto::identity::credential::v1 as wire;

    let mut proto = credential_envelope_to_proto(&sample_envelope()).unwrap();
    let subject = proto.credential_subject.as_option_mut().unwrap();
    subject.credential_subject_identifier =
        Some(wire::CredentialSubjectIdentifier::default()).into();
    assert!(matches!(
        credential_envelope_from_proto(&proto),
        Err(CredentialError::InvalidInput(
            CredentialInvalidReason::InvalidSubjectId
        ))
    ));
}
