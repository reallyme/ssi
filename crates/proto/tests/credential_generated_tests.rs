// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Tests for generated credential protobuf bindings.

#![cfg(feature = "generated")]
#![allow(missing_docs, clippy::indexing_slicing)]

use buffa::bytes::Buf;
use buffa::view::MessageView;
use buffa::{DecodeError, DecodeOptions, EnumValue, Message, MessageField};
use reallyme_ssi_proto::generated::proto::identity::credential::v1::{
    ClaimDefinition, ClaimDisclosurePolicy, ClaimOpening, ClaimOpeningView, ClaimType,
    ClaimsCommitment, ClaimsRegistry, CommitmentLimits, DisclosureMode, DomainTags, KeyAssurance,
    KeyReference, MerkleTreeInfo, PublicKeyMaterial, PublicKeyRef, RawPublicKey, Signature,
    SubjectPrivateBundle,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

fn key(did_url: &str, marker: u8) -> PublicKeyRef {
    use reallyme_ssi_proto::generated::proto::identity::credential::v1 as pb;

    PublicKeyRef {
        reference: MessageField::some(KeyReference {
            kind: Some(
                pb::__buffa::oneof::key_reference::Kind::DidVerificationMethod(
                    did_url.to_owned().into(),
                ),
            ),
        }),
        public_key: MessageField::some(PublicKeyMaterial {
            alg: EnumValue::from(pb::Algorithm::Ed25519),
            representation: Some(
                pb::__buffa::oneof::public_key_material::Representation::Raw(Box::new(
                    RawPublicKey {
                        serialization: EnumValue::from(pb::RawPublicKeySerialization::FixedWidth),
                        bytes: vec![marker; 32].into(),
                    },
                )),
            ),
        }),
        assurance: MessageField::some(KeyAssurance {
            kind: Some(pb::__buffa::oneof::key_assurance::Kind::None(Box::default())),
        }),
    }
}

#[test]
fn credential_claim_registry_proto_round_trips_with_buffa() {
    let mut registry = ClaimsRegistry {
        claimset_id: "eu.pid.v1".to_owned(),
        ..ClaimsRegistry::default()
    };
    registry.claims.insert(
        "age".to_owned(),
        ClaimDefinition {
            claim_id: "age".to_owned(),
            r#type: EnumValue::from(ClaimType::Integer),
            encoding: "JCS-UTF8".to_owned(),
            disclosure: MessageField::some(ClaimDisclosurePolicy {
                allow_reveal: true,
                predicates: vec![
                    EnumValue::from(DisclosureMode::Gte),
                    EnumValue::from(DisclosureMode::Lte),
                ],
                ..ClaimDisclosurePolicy::default()
            }),
            ..ClaimDefinition::default()
        },
    );

    let encoded = registry.encode_to_vec();
    let decoded_result = ClaimsRegistry::decode(&mut encoded.as_slice());
    assert!(decoded_result.is_ok());
    let decoded = match decoded_result {
        Ok(decoded) => decoded,
        Err(_) => return,
    };

    assert_eq!(decoded.claimset_id, "eu.pid.v1");
    let Some(age) = decoded.claims.get("age") else {
        return;
    };
    assert_eq!(age.encoding, "JCS-UTF8");
}

#[test]
fn credential_claim_bundle_proto_round_trips_with_buffa() {
    let bundle = SubjectPrivateBundle {
        holder_key: MessageField::some(key("did:example:holder#key-1", 1)),
        envelope_hash: vec![2; 32].into(),
        issuer_signature: MessageField::some(Signature {
            verification_key: MessageField::some(key("did:example:issuer#key-1", 2)),
            raw_rs: vec![3; 64].into(),
        }),
        tree: MessageField::some(MerkleTreeInfo { depth: 1, count: 1 }),
        claims: [ClaimOpening {
            claim_path: "/claims/age".to_owned().into(),
            salt: vec![4; 16].into(),
            value: b"42".to_vec().into(),
            index: 0,
            merkle_path: [vec![5; 32].into()].into_iter().collect(),
        }]
        .into_iter()
        .collect(),
    };
    let commitment = ClaimsCommitment {
        merkle_root: vec![7; 32],
        claimset_id: "eu.pid.v1".to_owned(),
        hash_alg: "sha-256".to_owned(),
        value_encoding: "JCS-UTF8".to_owned(),
        domain_tags: MessageField::some(DomainTags {
            clm: "CLM1".to_owned(),
            leaf: "LEAF1".to_owned(),
            node: "NODE1".to_owned(),
            ..DomainTags::default()
        }),
        limits: MessageField::some(CommitmentLimits {
            max_value_len: 1024,
            salt_len: 16,
            ..CommitmentLimits::default()
        }),
        ..ClaimsCommitment::default()
    };

    let encoded_bundle = bundle.encode_to_vec();
    let decoded_bundle_result = SubjectPrivateBundle::decode(&mut encoded_bundle.as_slice());
    assert!(decoded_bundle_result.is_ok());
    let decoded_bundle = match decoded_bundle_result {
        Ok(decoded) => decoded,
        Err(_) => return,
    };

    let encoded_commitment = commitment.encode_to_vec();
    let decoded_commitment_result = ClaimsCommitment::decode(&mut encoded_commitment.as_slice());
    assert!(decoded_commitment_result.is_ok());

    assert_eq!(decoded_bundle.claims.len(), 1);
    assert_eq!(decoded_bundle.claims[0].claim_path.as_str(), "/claims/age");
}

#[test]
fn subject_private_bundle_debug_redacts_openings() {
    const CLAIM_PATH: &str = "/claims/private-value";
    let bundle = SubjectPrivateBundle {
        claims: [ClaimOpening {
            claim_path: CLAIM_PATH.to_owned().into(),
            salt: vec![0xA5_u8; 16].into(),
            value: b"sensitive-value".to_vec().into(),
            index: 0,
            merkle_path: Default::default(),
        }]
        .into_iter()
        .collect(),
        holder_key: Default::default(),
        envelope_hash: Default::default(),
        issuer_signature: Default::default(),
        tree: Default::default(),
    };

    let debug = format!("{bundle:?}");
    assert!(debug.contains("[REDACTED]"));
    assert!(!debug.contains(CLAIM_PATH));
    assert!(!debug.contains("sensitive-value"));
}

#[test]
#[allow(clippy::expect_used)]
fn guarded_claim_opening_decodes_fragmented_input_and_rejects_invalid_wire() {
    let options = DecodeOptions::new()
        .with_max_message_size(128)
        .with_recursion_limit(8)
        .reject_unknown_fields();
    let mut fragments = [0x12, 3, 1]
        .as_slice()
        .chain([2, 3, 0x1a, 2, 4].as_slice())
        .chain([5].as_slice());
    let opening: ClaimOpening = options
        .decode(&mut fragments)
        .expect("a split salt and value decode into guarded owners");
    assert_eq!(opening.salt.as_slice(), &[1, 2, 3]);
    assert_eq!(opening.value.as_slice(), &[4, 5]);

    let mut unknown = [0x12, 1, 1, 0x30, 1].as_slice();
    assert!(matches!(
        options.decode::<ClaimOpening>(&mut unknown),
        Err(DecodeError::UnknownFieldLimitExceeded)
    ));
    let mut truncated = [0x12, 1, 1, 0x1a, 2, 4].as_slice();
    assert!(matches!(
        options.decode::<ClaimOpening>(&mut truncated),
        Err(DecodeError::UnexpectedEof)
    ));
}

#[test]
#[allow(clippy::expect_used)]
fn guarded_claim_opening_keeps_owned_json_and_refuses_view_export() {
    fn assert_cleanup<T: Zeroize + ZeroizeOnDrop>() {}
    assert_cleanup::<SubjectPrivateBundle>();
    assert_cleanup::<ClaimOpening>();
    assert_cleanup::<ClaimOpeningView<'_>>();

    let owned: ClaimOpening = serde_json::from_str(
        r#"{"claimPath":"/claims/age","salt":"AQI=","index":7,"merklePath":["AwQ="]}"#,
    )
    .expect("guarded owned fields keep ProtoJSON decoding");
    assert_eq!(owned.salt.as_slice(), &[1, 2]);
    assert_eq!(owned.merkle_path[0].as_slice(), &[3, 4]);
    let encoded = owned.encode_to_vec();
    let view = ClaimOpeningView::decode_view(&encoded).expect("the eager view decodes");
    assert!(serde_json::to_string(&view).is_err());
    let empty = ClaimOpeningView::decode_view(&[]).expect("the empty view decodes");
    assert!(serde_json::to_string(&empty).is_err());
    assert!(serde_json::to_string(&owned).is_ok());
    assert!(serde_json::from_str::<ClaimOpening>(r#"{"salt":"AQ==","salt":"Ag=="}"#).is_err());

    let mut cloned = owned.clone();
    cloned.zeroize();
    assert!(cloned.salt.is_empty());
    assert!(cloned.merkle_path.is_empty());
    assert_eq!(cloned.index, 0);
    assert_eq!(owned.index, 7);
    assert_eq!(owned.salt.as_slice(), &[1, 2]);
}
