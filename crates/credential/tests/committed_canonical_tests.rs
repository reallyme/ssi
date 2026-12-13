// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout,
    clippy::print_stderr
)]
//! Test coverage for this crate.

use reallyme_credential::committed::{
    canonical::canonical_credential_bytes,
    model::{
        AssuranceLevel, ClaimsCommitment, CommitmentLimits, CredentialAlgorithm,
        CredentialEnvelope, CredentialKind, CredentialStatus, CredentialSubject,
        CredentialSubjectIdentifier, DomainTags, HolderBinding, IssuerIdentifier, KeyAssurance,
        KeyReference, PublicKeyRef, PublicKeyRepresentation, RawPublicKeySerialization, Signature,
        StatusPurpose,
    },
};

#[cfg(feature = "proto")]
#[path = "committed_canonical_tests/credential_identifier_tests.rs"]
mod credential_identifier_tests;

fn sample_envelope() -> CredentialEnvelope {
    CredentialEnvelope {
        kind: CredentialKind::Pid,
        profile_id: "pid-basic".into(),
        assurance: AssuranceLevel::Substantial,

        issuer_identifier: IssuerIdentifier::Did("did:test:issuer".into()),
        issuer_country: "EU".into(),

        valid_from: 1_700_000_000,
        valid_until: 1_800_000_000,

        status: CredentialStatus {
            status_list_url: "https://example.com/status".into(),
            status_list_id: [0u8; 32],
            status_list_index: 42,
            purpose: StatusPurpose::Revocation,
        },

        subject: CredentialSubject {
            credential_subject_identifier: Some(CredentialSubjectIdentifier::Did(
                "did:test:subject".into(),
            )),
            holder_binding: HolderBinding::CryptographicKey(p256_key("did:test:subject#key-1", 1)),
        },

        claims_commitment: ClaimsCommitment {
            merkle_root: vec![9u8; 32],
            claimset_id: "pid-basic".into(),
            hash_alg: "sha-256".into(),
            value_encoding: "RM-CV-JCS-V1".into(),
            domain_tags: DomainTags {
                clm: "CLM1".into(),
                leaf: "LEAF1".into(),
                node: "NODE1".into(),
            },
            limits: CommitmentLimits {
                max_value_len: 64,
                salt_len: 16,
            },
        },

        qeaa_compliance: None,

        issuer_signature: Signature {
            verification_key: p256_key("did:test:issuer#key-1", 2),
            raw_rs: vec![7u8; 64],
        },
    }
}

fn p256_key(did_url: &str, marker: u8) -> PublicKeyRef {
    const P256_GENERATOR: [u8; 65] = [
        0x04, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4,
        0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8,
        0x98, 0xc2, 0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a,
        0x7c, 0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40,
        0x68, 0x37, 0xbf, 0x51, 0xf5,
    ];
    const P256_GENERATOR_TIMES_TWO: [u8; 65] = [
        0x04, 0x7c, 0xf2, 0x7b, 0x18, 0x8d, 0x03, 0x4f, 0x7e, 0x8a, 0x52, 0x38, 0x03, 0x04, 0xb5,
        0x1a, 0xc3, 0xc0, 0x89, 0x69, 0xe2, 0x77, 0xf2, 0x1b, 0x35, 0xa6, 0x0b, 0x48, 0xfc, 0x47,
        0x66, 0x99, 0x78, 0x07, 0x77, 0x55, 0x10, 0xdb, 0x8e, 0xd0, 0x40, 0x29, 0x3d, 0x9a, 0xc6,
        0x9f, 0x74, 0x30, 0xdb, 0xba, 0x7d, 0xad, 0xe6, 0x3c, 0xe9, 0x82, 0x29, 0x9e, 0x04, 0xb7,
        0x9d, 0x22, 0x78, 0x73, 0xd1,
    ];
    let bytes = match marker {
        1 => P256_GENERATOR,
        _ => P256_GENERATOR_TIMES_TWO,
    };
    PublicKeyRef {
        alg: CredentialAlgorithm::P256,
        reference: KeyReference::DidVerificationMethod(did_url.into()),
        public_key: PublicKeyRepresentation::Raw {
            serialization: RawPublicKeySerialization::Sec1Uncompressed,
            bytes: bytes.to_vec(),
        },
        assurance: KeyAssurance::None,
    }
}

fn sample_qeaa() -> reallyme_credential_audit::QeaaCompliance {
    use reallyme_credential_audit::{
        AuditInfo, IdentityProofing, IdentityProofingLevel, IssuerCredential, KeyManagement,
        QeaaCompliance, QeaaPolicies, QtspInfo, RevocationPolicy, StatusMethod,
    };

    QeaaCompliance {
        qtsp: QtspInfo {
            tsp_name: "ReallyMe QTSP".to_string(),
            tsp_id: "RM-QTSP-1".to_string(),
            tsp_role: reallyme_credential_audit::QtspRole::QeaaProvider,
        },
        policies: QeaaPolicies {
            policy_id: "urn:eu:eidas:qeaa:policy:1".to_string(),
            standards: vec!["eIDAS2".to_string()],
        },
        issuer_credential: IssuerCredential {
            kind: reallyme_credential_audit::IssuerCredentialKind::X509,
            cert_fingerprint_sha256: [
                0x3a, 0xdd, 0xe0, 0x1b, 0x2d, 0xe5, 0x4e, 0x88, 0x79, 0x40, 0x48, 0xd5, 0x51, 0xbb,
                0x98, 0x6b, 0xc1, 0xb2, 0xb8, 0x5d, 0xd0, 0x10, 0x1e, 0x80, 0x81, 0xe7, 0x09, 0xc4,
                0xa6, 0xab, 0x57, 0xed,
            ],
            cert_chain_der: vec![vec![0x30, 0x82, 0x01, 0x0a]],
            trusted_list_ref: "https://example.com/tsl.xml".to_string(),
            policy_oids: vec!["0.4.0.194112.1.3".to_string()],
            qcstatements_oids: vec!["0.4.0.1862.1.6".to_string()],
        },
        key_management: KeyManagement {
            signing_key_id: "kid-1".to_string(),
            protection: reallyme_credential_audit::KeyProtection::Hsm,
        },
        identity_proofing: IdentityProofing {
            standard: "ETSI TS 119 461".to_string(),
            loip: IdentityProofingLevel::High,
            evidence_ref: "urn:proof:evidence:1".to_string(),
            evidence_hash: [9u8; 32],
        },
        audit: AuditInfo {
            audit_standard: "ISO-19011".to_string(),
            audit_report_ref: "urn:audit:report:1".to_string(),
            audit_report_hash: [11u8; 32],
            period_from_unix: 1_700_000_000,
            period_to_unix: 1_800_000_000,
        },
        revocation: RevocationPolicy {
            status_method: StatusMethod::StatusList,
            signing_key_id: "kid-status-1".to_string(),
            max_status_age_seconds: 3600,
        },
    }
}

#[test]
fn canonical_bytes_are_deterministic() {
    let env = sample_envelope();

    let a = canonical_credential_bytes(&env).unwrap();
    let b = canonical_credential_bytes(&env).unwrap();

    assert_eq!(a, b);
}

#[test]
fn canonical_bytes_ignore_signature_field() {
    let env1 = sample_envelope();
    let mut env2 = sample_envelope();

    // Change issuer signature
    env2.issuer_signature.raw_rs = vec![9u8; 64];

    let a = canonical_credential_bytes(&env1).unwrap();
    let b = canonical_credential_bytes(&env2).unwrap();

    // Signature must NOT affect canonical bytes
    assert_eq!(a, b);
}

#[test]
fn canonical_bytes_with_qeaa_are_stable_and_non_empty() {
    let mut env = sample_envelope();
    env.kind = CredentialKind::Qeaa;
    env.qeaa_compliance = Some(sample_qeaa());

    let a = canonical_credential_bytes(&env).expect("qeaa canonicalization should succeed");
    let b = canonical_credential_bytes(&env).expect("qeaa canonicalization should succeed");

    assert!(!a.is_empty());
    assert_eq!(a, b);
}

#[test]
#[cfg(feature = "proto")]
fn subject_omission_is_optional_and_the_issuer_identifier_is_required() {
    use buffa::MessageField;
    use reallyme_credential::{credential_envelope_from_proto, credential_envelope_to_proto};
    use reallyme_ssi_proto::generated::proto::identity::credential::v1::{
        credential_subject_identifier::Kind, CredentialSubjectIdentifier as SubjectIdentifier,
    };

    let mut envelope = sample_envelope();
    envelope.subject.credential_subject_identifier = None;
    let proto = credential_envelope_to_proto(&envelope).expect("encode absent subject identifier");
    assert!(proto
        .credential_subject
        .as_option()
        .unwrap()
        .credential_subject_identifier
        .as_option()
        .is_none());
    let restored = credential_envelope_from_proto(&proto).expect("read absent identifier");
    assert_eq!(restored, envelope);

    let mut legacy = proto.clone();
    legacy
        .credential_subject
        .as_option_mut()
        .unwrap()
        .credential_subject_identifier = MessageField::some(SubjectIdentifier {
        kind: Some(Kind::OmittedIdentifier(Box::default())),
    });
    let restored_legacy =
        credential_envelope_from_proto(&legacy).expect("read historical omission");
    assert_eq!(restored_legacy, envelope);
    assert_eq!(
        canonical_credential_bytes(&restored_legacy).unwrap(),
        canonical_credential_bytes(&restored).unwrap()
    );

    legacy
        .credential_subject
        .as_option_mut()
        .unwrap()
        .credential_subject_identifier = MessageField::some(SubjectIdentifier::default());
    assert!(credential_envelope_from_proto(&legacy).is_err());

    let mut missing_issuer = proto;
    missing_issuer.issuer_identifier = MessageField::none();
    assert!(credential_envelope_from_proto(&missing_issuer).is_err());
}

#[test]
#[cfg(feature = "proto")]
fn issuer_and_subject_uri_identifiers_round_trip_without_normalization() {
    use buffa::Message;
    use reallyme_credential::{credential_envelope_from_proto, credential_envelope_to_proto};
    use reallyme_ssi_proto::generated::proto::identity::credential::v1 as wire;
    use zeroize::Zeroizing;

    let mut envelope = sample_envelope();
    envelope.issuer_identifier = IssuerIdentifier::Uri("urn:example:issuer%2Fone".into());
    envelope.subject.credential_subject_identifier = Some(CredentialSubjectIdentifier::Uri(
        "https://EXAMPLE.test/identifiers/%7eexample#subject".into(),
    ));

    let message = credential_envelope_to_proto(&envelope).unwrap();
    let encoded = Zeroizing::new(message.encode_to_vec());
    let decoded = wire::CredentialEnvelope::decode(&mut encoded.as_slice()).unwrap();
    let restored = credential_envelope_from_proto(&decoded).unwrap();
    assert_eq!(restored, envelope);
}

#[test]
#[cfg(feature = "proto")]
fn generated_credential_boundary_rejects_malformed_uri_identifiers_for_each_role() {
    use buffa::MessageField;
    use reallyme_credential::{
        credential_envelope_from_proto, credential_envelope_to_proto, CredentialError,
        CredentialInvalidReason,
    };
    use reallyme_ssi_proto::generated::proto::identity::credential::v1 as wire;

    let message = credential_envelope_to_proto(&sample_envelope()).unwrap();
    for invalid in [
        "relative/path",
        "not a:uri",
        "urn:example:%zz",
        " urn:example:id",
    ] {
        let mut issuer = message.clone();
        issuer.issuer_identifier = MessageField::some(wire::IssuerIdentifier {
            kind: Some(wire::issuer_identifier::Kind::Uri(invalid.into())),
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
                kind: Some(wire::credential_subject_identifier::Kind::Uri(
                    invalid.into(),
                )),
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
fn credential_subject_cardinality_and_binding_are_independent_on_the_wire() {
    use buffa::{Message, MessageField};
    use reallyme_credential::{
        credential_envelope_from_proto, credential_envelope_to_proto, CredentialError,
        CredentialProtoField, CredentialProtoReason,
    };
    use reallyme_ssi_proto::generated::proto::identity::credential::v1 as wire;
    use zeroize::Zeroizing;

    for identifier in [
        None,
        Some(CredentialSubjectIdentifier::Uri(
            "https://example.test/subjects/123".into(),
        )),
    ] {
        for binding in [
            HolderBinding::CryptographicKey(p256_key("did:test:holder#key-1", 1)),
            HolderBinding::BearerWithoutBinding,
            HolderBinding::ClaimsBased(vec!["name".into()]),
        ] {
            let mut envelope = sample_envelope();
            envelope.subject.credential_subject_identifier = identifier.clone();
            envelope.subject.holder_binding = binding;
            let message = credential_envelope_to_proto(&envelope).unwrap();
            let encoded = Zeroizing::new(message.encode_to_vec());
            let decoded = wire::CredentialEnvelope::decode(&mut encoded.as_slice()).unwrap();
            let restored = credential_envelope_from_proto(&decoded).unwrap();
            assert_eq!(restored, envelope);

            let mut missing_subject = decoded.clone();
            missing_subject.credential_subject = MessageField::none();
            assert!(matches!(
                credential_envelope_from_proto(&missing_subject),
                Err(CredentialError::Proto(CredentialProtoReason::MissingField(
                    CredentialProtoField::Subject
                )))
            ));

            let mut missing_binding = decoded;
            missing_binding
                .credential_subject
                .as_option_mut()
                .unwrap()
                .holder_binding = MessageField::none();
            assert!(matches!(
                credential_envelope_from_proto(&missing_binding),
                Err(CredentialError::Proto(CredentialProtoReason::MissingField(
                    CredentialProtoField::SubjectKey
                )))
            ));
        }
    }
}

#[test]
#[cfg(all(feature = "native", feature = "proto"))]
fn generated_public_key_representations_preserve_the_same_curve_point_and_reference() {
    use buffa::Message;
    use reallyme_codec::multikey::encode_multikey;
    use reallyme_cose::{cose_key_from_public_bytes, cose_key_to_vec, Algorithm};
    use reallyme_credential_claims::{
        public_key_bytes, public_key_ref_from_proto, public_key_ref_to_proto,
    };
    use reallyme_crypto::{
        jwk::{p256_public_key_to_jwk_jcs, JwkOptions},
        p256::{compress_public_key, decompress_public_key, public_key_from_spki_der},
    };
    use reallyme_ssi_proto::generated::proto::identity::credential::v1 as wire;
    use zeroize::Zeroizing;

    let (mut key, _) = certified_holder_key();
    let PublicKeyRepresentation::SubjectPublicKeyInfoDer(spki) = &key.public_key else {
        panic!("certificate fixture must supply its subject public key info");
    };
    let spki = spki.clone();
    let compressed = public_key_from_spki_der(&spki).unwrap();
    let uncompressed = decompress_public_key(&compressed).unwrap();
    let jwk = p256_public_key_to_jwk_jcs(&uncompressed, JwkOptions::default()).unwrap();
    let cose = cose_key_from_public_bytes(Algorithm::P256, &uncompressed)
        .and_then(|key| cose_key_to_vec(&key))
        .unwrap();
    let multikey = encode_multikey("p256-pub", &compressed).unwrap();
    let reference = key.reference.clone();
    for representation in [
        PublicKeyRepresentation::JwkJson(jwk.into_bytes()),
        PublicKeyRepresentation::CoseKey(cose.to_vec()),
        PublicKeyRepresentation::Multikey(multikey),
        PublicKeyRepresentation::SubjectPublicKeyInfoDer(spki),
        PublicKeyRepresentation::Raw {
            serialization: RawPublicKeySerialization::Sec1Compressed,
            bytes: compressed.to_vec(),
        },
        PublicKeyRepresentation::Raw {
            serialization: RawPublicKeySerialization::Sec1Uncompressed,
            bytes: uncompressed.clone(),
        },
    ] {
        key.public_key = representation;
        let encoded = Zeroizing::new(public_key_ref_to_proto(&key).encode_to_vec());
        let decoded = wire::PublicKeyRef::decode(&mut encoded.as_slice()).unwrap();
        let restored = public_key_ref_from_proto(&decoded).unwrap();
        let point = public_key_bytes(&restored).unwrap();
        // Multikey and raw SEC1 may preserve the compressed encoding. Compare
        // the curve points through the shared SEC1 encoder.
        let comparable = if point.len() == compressed.len() {
            point
        } else {
            compress_public_key(&point).unwrap()
        };
        assert_eq!(comparable, compressed);
        assert_eq!(restored.alg, CredentialAlgorithm::P256);
        assert_eq!(restored.reference, reference);
        assert_eq!(restored.assurance, KeyAssurance::None);
    }
}

#[test]
#[cfg(feature = "proto")]
fn generated_holder_binding_preserves_each_public_key_reference() {
    use buffa::Message;
    use reallyme_credential::{holder_binding_from_proto, holder_binding_to_proto};
    use reallyme_ssi_proto::generated::proto::identity::credential::v1 as wire;
    use zeroize::Zeroizing;

    let (mut key, certificate_der) = certified_holder_key();
    for reference in [
        KeyReference::DidVerificationMethod("did:test:holder#key-1".into()),
        KeyReference::X509Certificate(certificate_der),
        KeyReference::DirectPublicKey,
    ] {
        key.reference = reference;
        let binding = HolderBinding::CryptographicKey(key.clone());
        let encoded = Zeroizing::new(holder_binding_to_proto(&binding).encode_to_vec());
        let decoded = wire::HolderBinding::decode(&mut encoded.as_slice()).unwrap();
        assert_eq!(holder_binding_from_proto(&decoded).unwrap(), binding);
    }
}

#[cfg(feature = "proto")]
fn certified_holder_key() -> (PublicKeyRef, Vec<u8>) {
    let certificate = reallyme_trust_x509::parse_cert_der(include_bytes!(
        "../../trust/x509/tests/fixtures/ecdsa/matrix/p256-sha256-signer-low.der"
    ))
    .unwrap();
    let mut key = p256_key("did:test:holder#key-1", 1);
    key.public_key = PublicKeyRepresentation::SubjectPublicKeyInfoDer(certificate.spki_der.clone());
    (key, certificate.der.clone())
}

#[test]
#[cfg(feature = "proto")]
fn generated_key_assurance_keeps_each_evidence_kind_distinct() {
    use buffa::Message;
    use reallyme_credential_claims::{public_key_ref_from_proto, public_key_ref_to_proto};
    use reallyme_ssi_proto::generated::proto::identity::credential::v1 as wire;
    use zeroize::Zeroizing;

    let (mut key, certificate_der) = certified_holder_key();
    key.reference = KeyReference::X509Certificate(certificate_der.clone());
    // Attestation payload verification belongs to the selected protocol.
    // The generated credential boundary preserves the declared evidence kind.
    for assurance in [
        KeyAssurance::None,
        KeyAssurance::KeyAttestation(vec![0x21]),
        KeyAssurance::HardwareAttestation(vec![0x34]),
        KeyAssurance::X509Chain(vec![certificate_der]),
    ] {
        key.assurance = assurance;
        let encoded = Zeroizing::new(public_key_ref_to_proto(&key).encode_to_vec());
        let decoded = wire::PublicKeyRef::decode(&mut encoded.as_slice()).unwrap();
        assert_eq!(public_key_ref_from_proto(&decoded).unwrap(), key);
    }
}

#[test]
#[cfg(feature = "proto")]
fn generated_key_assurance_rejects_empty_positive_evidence() {
    use reallyme_credential_claims::{
        public_key_ref_from_proto, public_key_ref_to_proto, ClaimsError, ClaimsInvalidReason,
    };

    let mut key = p256_key("did:test:holder#key-1", 1);
    for assurance in [
        KeyAssurance::KeyAttestation(Vec::new()),
        KeyAssurance::HardwareAttestation(Vec::new()),
        KeyAssurance::X509Chain(Vec::new()),
    ] {
        key.assurance = assurance;
        let invalid = public_key_ref_to_proto(&key);
        assert!(matches!(
            public_key_ref_from_proto(&invalid),
            Err(ClaimsError::InvalidInput(
                ClaimsInvalidReason::InvalidCommitmentMaterial
            ))
        ));
    }
}

#[test]
#[cfg(feature = "proto")]
fn generated_cryptographic_holder_binding_requires_a_selected_key_reference() {
    use buffa::MessageField;
    use reallyme_credential::{
        holder_binding_from_proto, holder_binding_to_proto, CredentialError,
    };
    use reallyme_credential_claims::{ClaimsError, ClaimsInvalidReason};
    use reallyme_ssi_proto::generated::proto::identity::credential::v1::holder_binding::Mode;

    let binding = HolderBinding::CryptographicKey(p256_key("did:test:holder#key-1", 1));
    let mut message = holder_binding_to_proto(&binding);
    let Some(Mode::CryptographicKey(key)) = message.mode.as_mut() else {
        panic!("cryptographic holder binding fixture must contain its public key");
    };
    key.reference = MessageField::none();
    assert!(matches!(
        holder_binding_from_proto(&message),
        Err(CredentialError::Claims(ClaimsError::InvalidInput(
            ClaimsInvalidReason::InvalidCommitmentMaterial
        )))
    ));
}

#[test]
#[cfg(feature = "proto")]
fn generated_credentials_reject_invalid_claims_based_holder_bindings() {
    use buffa::MessageField;
    use reallyme_credential::{
        credential_envelope_from_proto, credential_envelope_to_proto, CredentialError,
        CredentialInvalidReason,
    };
    use reallyme_ssi_proto::generated::proto::identity::credential::v1 as wire;

    let message = credential_envelope_to_proto(&sample_envelope()).unwrap();
    for claim_ids in [vec![], vec!["name", "name"], vec![" "]] {
        let mut invalid = message.clone();
        let subject = invalid.credential_subject.as_option_mut().unwrap();
        subject.holder_binding = MessageField::some(wire::HolderBinding {
            mode: Some(wire::holder_binding::Mode::ClaimsBased(Box::new(
                wire::ClaimsBasedHolderBinding {
                    claim_ids: claim_ids.into_iter().map(Into::into).collect(),
                },
            ))),
        });
        assert!(matches!(
            credential_envelope_from_proto(&invalid),
            Err(CredentialError::InvalidInput(
                CredentialInvalidReason::InvalidSubjectId
            ))
        ));
    }
}

#[test]
#[cfg(feature = "proto")]
fn opaque_issuer_and_subject_identifiers_round_trip_as_separate_roles() {
    use buffa::Message;
    use reallyme_credential::{
        credential_envelope_from_proto, credential_envelope_to_proto, MAX_CREDENTIAL_TEXT_BYTES,
    };
    use reallyme_ssi_proto::generated::proto::identity::credential::v1 as wire;
    use zeroize::Zeroizing;

    let mut envelope = sample_envelope();
    envelope.issuer_identifier = IssuerIdentifier::OpaqueIdentifier("profile-issuer".into());
    envelope.subject.credential_subject_identifier = Some(
        CredentialSubjectIdentifier::OpaqueIdentifier("s".repeat(MAX_CREDENTIAL_TEXT_BYTES)),
    );
    let message = credential_envelope_to_proto(&envelope).unwrap();
    let encoded = Zeroizing::new(message.encode_to_vec());
    let decoded = wire::CredentialEnvelope::decode(&mut encoded.as_slice()).unwrap();
    assert_eq!(credential_envelope_from_proto(&decoded).unwrap(), envelope);
}

#[test]
#[cfg(feature = "proto")]
fn generated_credential_boundary_rejects_invalid_opaque_identifiers_in_both_roles() {
    use buffa::MessageField;
    use reallyme_credential::{
        credential_envelope_from_proto, credential_envelope_to_proto, CredentialError,
        CredentialInvalidReason, MAX_CREDENTIAL_TEXT_BYTES,
    };
    use reallyme_ssi_proto::generated::proto::identity::credential::v1 as wire;

    let message = credential_envelope_to_proto(&sample_envelope()).unwrap();
    let beyond_limit = MAX_CREDENTIAL_TEXT_BYTES.checked_add(1).unwrap();
    for invalid in [
        String::new(),
        "bad\nreference".into(),
        "s".repeat(beyond_limit),
    ] {
        let mut issuer = message.clone();
        issuer.issuer_identifier = MessageField::some(wire::IssuerIdentifier {
            kind: Some(wire::issuer_identifier::Kind::OpaqueIdentifier(
                invalid.clone().into(),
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
                kind: Some(wire::credential_subject_identifier::Kind::OpaqueIdentifier(
                    invalid.into(),
                )),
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
fn credential_dids_and_did_urls_round_trip_without_normalization() {
    use buffa::Message;
    use reallyme_credential::{credential_envelope_from_proto, credential_envelope_to_proto};
    use reallyme_ssi_proto::generated::proto::identity::credential::v1 as wire;
    use zeroize::Zeroizing;

    let mut envelope = sample_envelope();
    envelope.issuer_identifier = IssuerIdentifier::Did("did:example:root::issuer".into());
    envelope.subject.credential_subject_identifier = Some(CredentialSubjectIdentifier::Did(
        "did:example:serial%2F1/credentials/1?versionId=5#subject".into(),
    ));
    let message = credential_envelope_to_proto(&envelope).unwrap();
    let encoded = Zeroizing::new(message.encode_to_vec());
    let decoded = wire::CredentialEnvelope::decode(&mut encoded.as_slice()).unwrap();
    assert_eq!(credential_envelope_from_proto(&decoded).unwrap(), envelope);
}

#[test]
#[cfg(feature = "proto")]
fn generated_credential_boundary_rejects_malformed_dids_for_each_role() {
    use buffa::MessageField;
    use reallyme_credential::{
        credential_envelope_from_proto, credential_envelope_to_proto, CredentialError,
        CredentialInvalidReason,
    };
    use reallyme_ssi_proto::generated::proto::identity::credential::v1 as wire;

    let decoded = credential_envelope_to_proto(&sample_envelope()).unwrap();
    for invalid in [
        "did:example",
        "did:example:",
        "did:example:issuer:",
        "did:Example:issuer",
        "did:example:invalid;name",
        "did:example:invalid%2G",
        "did://example:issuer",
    ] {
        let mut issuer = decoded.clone();
        issuer.issuer_identifier = MessageField::some(wire::IssuerIdentifier {
            kind: Some(wire::issuer_identifier::Kind::Did(invalid.into())),
        });
        assert!(matches!(
            credential_envelope_from_proto(&issuer),
            Err(CredentialError::InvalidInput(
                CredentialInvalidReason::InvalidIssuerId
            ))
        ));

        let mut subject = decoded.clone();
        subject
            .credential_subject
            .as_option_mut()
            .unwrap()
            .credential_subject_identifier =
            MessageField::some(wire::CredentialSubjectIdentifier {
                kind: Some(wire::credential_subject_identifier::Kind::Did(
                    invalid.into(),
                )),
            });
        assert!(matches!(
            credential_envelope_from_proto(&subject),
            Err(CredentialError::InvalidInput(
                CredentialInvalidReason::InvalidSubjectId
            ))
        ));
    }
}
