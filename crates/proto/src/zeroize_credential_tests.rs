// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{EnumValue, MessageField};

use super::{pb, zeroize_credential_envelope, zeroize_subject_private_bundle};

fn key(did_url: &str, marker: u8) -> pb::PublicKeyRef {
    pb::PublicKeyRef {
        reference: MessageField::some(pb::KeyReference {
            kind: Some(
                pb::__buffa::oneof::key_reference::Kind::DidVerificationMethod(
                    did_url.to_owned().into(),
                ),
            ),
        }),
        public_key: MessageField::some(pb::PublicKeyMaterial {
            alg: EnumValue::from(pb::Algorithm::Ed25519),
            representation: Some(
                pb::__buffa::oneof::public_key_material::Representation::Raw(Box::new(
                    pb::RawPublicKey {
                        serialization: EnumValue::from(pb::RawPublicKeySerialization::FixedWidth),
                        bytes: vec![marker; 32].into(),
                    },
                )),
            ),
        }),
        assurance: MessageField::some(pb::KeyAssurance {
            kind: Some(pb::__buffa::oneof::key_assurance::Kind::None(Box::default())),
        }),
    }
}

#[test]
fn credential_cleanup_recursively_clears_identifying_and_signature_material() {
    let mut envelope = pb::CredentialEnvelope::default()
        .with_profile_id("sensitive-profile")
        .with_issuer_country("GB")
        .with_issuer_identifier(MessageField::some(
            pb::IssuerIdentifier::default().with_kind(
                pb::__buffa::oneof::issuer_identifier::Kind::Did(
                    "did:example:sensitive-issuer".into(),
                ),
            ),
        ))
        .with_status(MessageField::some(
            pb::CredentialStatus::default()
                .with_status_list_url("https://private.example/status")
                .with_status_list_id(vec![4; 32])
                .with_status_list_index(7),
        ))
        .with_credential_subject(MessageField::some(pb::CredentialSubject {
            credential_subject_identifier: MessageField::some(
                pb::CredentialSubjectIdentifier::default().with_kind(
                    pb::__buffa::oneof::credential_subject_identifier::Kind::OpaqueIdentifier(
                        "sensitive-subject".into(),
                    ),
                ),
            ),
            holder_binding: MessageField::some(pb::HolderBinding::default().with_mode(
                pb::__buffa::oneof::holder_binding::Mode::CryptographicKey(Box::new(key(
                    "did:example:sensitive-subject#key-1",
                    5,
                ))),
            )),
        }))
        .with_issuer_signature(MessageField::some(pb::Signature {
            verification_key: MessageField::some(key("did:example:sensitive-issuer#key-1", 6)),
            raw_rs: vec![6; 64].into(),
        }));

    zeroize_credential_envelope(&mut envelope);

    assert_eq!(envelope, pb::CredentialEnvelope::default());
}

#[test]
fn subject_bundle_cleanup_clears_private_openings_and_signatures() {
    let mut bundle = pb::SubjectPrivateBundle {
        holder_key: MessageField::some(key("did:example:holder#key-1", 3)),
        envelope_hash: vec![4; 32].into(),
        issuer_signature: MessageField::some(pb::Signature {
            verification_key: MessageField::some(key("did:example:issuer#key-1", 4)),
            raw_rs: vec![5; 64].into(),
        }),
        tree: MessageField::some(pb::MerkleTreeInfo { depth: 1, count: 1 }),
        claims: [pb::ClaimOpening {
            claim_path: "/claims/name".to_owned().into(),
            salt: vec![6; 16].into(),
            value: b"private".to_vec().into(),
            index: 0,
            merkle_path: [vec![7; 32].into()].into_iter().collect(),
        }]
        .into_iter()
        .collect(),
    };

    zeroize_subject_private_bundle(&mut bundle);

    assert!(bundle.holder_key.as_option().is_none());
    assert!(bundle.envelope_hash.is_empty());
    assert!(bundle.issuer_signature.as_option().is_none());
    assert!(bundle.tree.as_option().is_none());
    assert!(bundle.claims.is_empty());
}
