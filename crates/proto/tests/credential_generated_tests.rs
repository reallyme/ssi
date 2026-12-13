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
    SubjectPrivateBundle, SubjectPrivateBundleView,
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
        merkle_root: vec![7; 32].into(),
        claimset_id: "eu.pid.v1".into(),
        hash_alg: "sha-256".into(),
        value_encoding: "JCS-UTF8".into(),
        domain_tags: MessageField::some(DomainTags {
            clm: "CLM1".into(),
            leaf: "LEAF1".into(),
            node: "NODE1".into(),
        }),
        limits: MessageField::some(CommitmentLimits {
            max_value_len: 1024,
            salt_len: 16,
        }),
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

#[test]
#[allow(clippy::expect_used)]
fn guarded_bundle_view_checks_children_and_materializes_the_same_wire_values() {
    // The repeated opening includes a UTF-8 path, a salt, and an index.
    let wire = [0x2a, 8, 0x0a, 1, b'a', 0x12, 1, 0xa5, 0x20, 7];
    let options = DecodeOptions::new()
        .with_max_message_size(wire.len())
        .with_recursion_limit(1)
        .reject_unknown_fields();
    let bundle: SubjectPrivateBundle = options
        .decode(&mut wire.as_slice())
        .expect("the owned decode accepts the complete tree");
    let view: SubjectPrivateBundleView<'_> = options
        .decode_view(&wire)
        .expect("the eager view accepts the complete tree");
    assert_eq!(bundle.encode_to_vec(), wire);
    assert_eq!(view.to_owned_message().expect("the view is valid"), bundle);
    assert!(serde_json::to_string(&view).is_err());

    let nested_unknown = [0x2a, 2, 0x30, 1];
    let nested_invalid = [0x2a, 3, 0x0a, 1, 0xff];
    for (wire, error) in [
        (
            nested_unknown.as_slice(),
            DecodeError::UnknownFieldLimitExceeded,
        ),
        (nested_invalid.as_slice(), DecodeError::InvalidUtf8),
    ] {
        let mut remaining = wire;
        assert_eq!(
            options.decode::<SubjectPrivateBundle>(&mut remaining),
            Err(error.clone())
        );
        assert!(matches!(
            options.decode_view::<SubjectPrivateBundleView<'_>>(wire),
            Err(actual) if actual == error
        ));
    }

    assert_eq!(
        options
            .clone()
            .with_max_message_size(2)
            .decode::<SubjectPrivateBundle>(&mut wire.as_slice()),
        Err(DecodeError::MessageTooLarge),
    );
    assert_eq!(
        options
            .clone()
            .with_recursion_limit(0)
            .decode::<SubjectPrivateBundle>(&mut wire.as_slice()),
        Err(DecodeError::RecursionLimitExceeded),
    );
    assert_eq!(
        options
            .with_element_memory_limit(0)
            .decode::<SubjectPrivateBundle>(&mut wire.as_slice()),
        Err(DecodeError::ElementMemoryLimitExceeded),
    );
}

#[test]
#[allow(clippy::expect_used)]
fn guarded_wire_replaces_fields_and_clears_a_failed_in_place_merge() {
    use reallyme_ssi_proto::generated::proto::identity::credential::v1::__buffa::oneof::key_reference::Kind;

    let options = DecodeOptions::new()
        .with_max_message_size(128)
        .reject_unknown_fields()
        .clear_on_merge_error();
    let key = options
        .decode::<KeyReference>(&mut [0x0a, 1, b'a', 0x12, 1, 0xb7].as_slice())
        .expect("protobuf oneof decoding keeps the last alternative");
    assert!(
        matches!(&key.kind, Some(Kind::X509CertificateDer(bytes)) if bytes.as_slice() == [0xb7])
    );

    let mut opening = options
        .decode::<ClaimOpening>(&mut [0x12, 1, 1, 0x12, 1, 2].as_slice())
        .expect("protobuf scalar decoding keeps the last occurrence");
    assert_eq!(opening.salt.as_slice(), &[2]);
    opening.index = 7;
    assert_eq!(
        options.merge_from_slice(&mut opening, &[0x12, 1, 3, 0x1a, 2, 4]),
        Err(DecodeError::UnexpectedEof),
    );
    assert_eq!(opening, ClaimOpening::default());
}

#[test]
#[allow(clippy::expect_used)]
fn guarded_repeated_bytes_survive_growth_and_keep_the_protojson_contract() {
    let mut opening: ClaimOpening = serde_json::from_str(
        r#"{"claim_path":"/claims/age","salt":"AQI=","merklePath":["AwQ="],"futureField":true}"#,
    )
    .expect("ProtoJSON keeps aliases and tolerates unknown fields on the generated type");
    let first_capacity = opening.merkle_path.capacity();
    for _ in 0..=first_capacity {
        opening.merkle_path.push(vec![5].into());
    }
    assert!(opening.merkle_path.capacity() > first_capacity);
    assert_eq!(opening.merkle_path[0].as_slice(), &[3, 4]);
    assert!(opening
        .merkle_path
        .iter()
        .skip(1)
        .all(|node| node.as_slice() == [5]));

    let json = serde_json::to_value(&opening).expect("owned JSON is supported");
    assert_eq!(json["claimPath"], "/claims/age");
    assert_eq!(json["salt"], "AQI=");
    assert_eq!(json["merklePath"][0], "AwQ=");
    assert!(serde_json::from_str::<ClaimOpening>(r#"{"salt":"AQI=","value":"!"}"#).is_err());
    assert!(serde_json::from_str::<SubjectPrivateBundle>(r#"{"claims":[],"claims":[]}"#).is_err());

    opening.clear();
    assert_eq!(opening, ClaimOpening::default());
}

#[test]
#[allow(clippy::expect_used)]
fn signed_transport_has_guarded_owners_and_rejects_view_json() {
    use reallyme_ssi_proto::generated::proto::identity::credential::v1::{
        SignedCredentialTransport, SignedCredentialTransportView,
    };

    fn assert_guard<T: ZeroizeOnDrop>() {}
    assert_guard::<SignedCredentialTransport>();
    assert_guard::<SignedCredentialTransportView<'_>>();

    let options = DecodeOptions::new()
        .with_max_message_size(64)
        .reject_unknown_fields();
    let transport: SignedCredentialTransportView<'_> =
        options.decode_view(&[]).expect("empty view decodes");
    assert!(serde_json::to_string(&transport).is_err());
    assert!(options
        .decode_from_slice::<SignedCredentialTransport>(&[0x20, 1])
        .is_err());
}
