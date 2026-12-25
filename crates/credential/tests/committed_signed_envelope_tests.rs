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

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;
use std::collections::BTreeMap;

use buffa::Message;
use reallyme_credential::committed::issue::{issue_credential, IssueInput, OsSaltRng};
use reallyme_credential::committed::model::{
    AssuranceLevel, CommitmentLimits, CredentialAlgorithm, CredentialKind, CredentialStatus,
    CredentialSubject, CredentialSubjectIdentifier, DomainTags, HolderBinding, IssuerIdentifier,
    KeyAssurance, KeyReference, PublicKeyRef, PublicKeyRepresentation, RawPublicKeySerialization,
    StatusPurpose,
};
use reallyme_credential::committed::signed_envelope::{
    decode_signed_envelope_cbor, encode_signed_envelope_cbor,
};
use reallyme_credential_claims::public_key_ref_to_proto;

use crypto_core::Algorithm as CryptoAlgorithm;
use crypto_dispatch::{generate_keypair, verify};

const OVERSIZED_SIGNED_ENVELOPE_BYTES: usize = (1024 * 1024) + 1;
const MAX_CANONICAL_CREDENTIAL_BYTES: usize = 960 * 1024;
const MAX_SIGNATURE_BYTES: usize = 8192;

fn base_input() -> IssueInput {
    IssueInput {
        kind: CredentialKind::Pid,
        profile_id: "claims-v1".into(),
        assurance: AssuranceLevel::Substantial,
        issuer_identifier: IssuerIdentifier::Did("did:test:issuer".into()),
        issuer_verification_key: ed25519_key("did:test:issuer#key-1", 2),
        issuer_country: "EU".into(),
        valid_from: 1_700_000_000,
        valid_until: 1_800_000_000,
        status: CredentialStatus {
            status_list_url: "https://example.com/status".into(),
            status_list_id: [0u8; 32],
            status_list_index: 0,
            purpose: StatusPurpose::Revocation,
        },
        subject: CredentialSubject {
            credential_subject_identifier: Some(CredentialSubjectIdentifier::Did(
                "did:test:subject".into(),
            )),
            holder_binding: HolderBinding::CryptographicKey(ed25519_key(
                "did:test:subject#key-1",
                1,
            )),
        },
        claimset_id: "claims-v1".into(),
        domain_tags: DomainTags {
            clm: "CLM1".into(),
            leaf: "LEAF1".into(),
            node: "NODE1".into(),
        },
        limits: CommitmentLimits {
            max_value_len: 64,
            salt_len: 16,
        },
        qeaa_compliance: None,
    }
}

fn ed25519_key(did_url: &str, marker: u8) -> PublicKeyRef {
    PublicKeyRef {
        alg: CredentialAlgorithm::Ed25519,
        reference: KeyReference::DidVerificationMethod(did_url.into()),
        public_key: PublicKeyRepresentation::Raw {
            serialization: RawPublicKeySerialization::FixedWidth,
            bytes: vec![marker; 32],
        },
        assurance: KeyAssurance::None,
    }
}

fn verification_key_bytes() -> Vec<u8> {
    public_key_ref_to_proto(&ed25519_key("did:test:issuer#key-1", 2)).encode_to_vec()
}

fn encode_signed_fields(fields: Vec<(ciborium::value::Value, ciborium::value::Value)>) -> Vec<u8> {
    let mut encoded = Vec::new();
    ciborium::ser::into_writer(&ciborium::value::Value::Map(fields), &mut encoded).unwrap();
    encoded
}

fn field(name: &str, value: Vec<u8>) -> (ciborium::value::Value, ciborium::value::Value) {
    (
        ciborium::value::Value::Text(name.to_owned()),
        ciborium::value::Value::Bytes(value),
    )
}

fn signed_fields(vc_canon: Vec<u8>, verification_key: Vec<u8>, sig: Vec<u8>) -> Vec<u8> {
    encode_signed_fields(vec![
        field("vc_canon", vc_canon),
        field("verification_key", verification_key),
        field("sig", sig),
    ])
}

#[test]
fn signed_envelope_roundtrip_and_verifies() {
    let (pubk, privk) = generate_keypair(CryptoAlgorithm::Ed25519).unwrap();

    let mut rng = OsSaltRng;

    let mut claims = BTreeMap::new();
    claims.insert(
        "email".into(),
        serde_json::from_value::<reallyme_ssi_proto::generated::json::JsonValue>(
            serde_json::json!("alice@example.com"),
        )
        .unwrap(),
    );

    let issued = issue_credential(
        base_input(),
        &claims,
        CryptoAlgorithm::Ed25519,
        &privk,
        &mut rng,
    )
    .unwrap();

    let se = encode_signed_envelope_cbor(&issued.envelope).unwrap();

    let (canon, sig) = decode_signed_envelope_cbor(&se).unwrap();

    verify(CryptoAlgorithm::Ed25519, &pubk, &canon, &sig.raw_rs).unwrap();

    // The original encoder emits the three fields in DAG-CBOR key order.
    let expected = encode_signed_fields(vec![
        field("sig", issued.envelope.issuer_signature.raw_rs.clone()),
        field("vc_canon", canon),
        field(
            "verification_key",
            public_key_ref_to_proto(&issued.envelope.issuer_signature.verification_key)
                .encode_to_vec(),
        ),
    ]);
    assert_eq!(se, expected);
}

#[test]
fn signed_envelope_decoder_rejects_malformed_ambiguous_and_oversized_inputs() {
    assert!(decode_signed_envelope_cbor(&[]).is_err());
    assert!(decode_signed_envelope_cbor(&vec![0_u8; OVERSIZED_SIGNED_ENVELOPE_BYTES]).is_err());

    let mut duplicate = Vec::new();
    ciborium::ser::into_writer(
        &ciborium::value::Value::Map(vec![
            (
                ciborium::value::Value::Text("vc_canon".into()),
                ciborium::value::Value::Bytes(vec![1]),
            ),
            (
                ciborium::value::Value::Text("sig_alg".into()),
                ciborium::value::Value::Text("ed25519".into()),
            ),
            (
                ciborium::value::Value::Text("sig_alg".into()),
                ciborium::value::Value::Text("p-256".into()),
            ),
            (
                ciborium::value::Value::Text("verification_method".into()),
                ciborium::value::Value::Text("did:test:issuer#key-1".into()),
            ),
            (
                ciborium::value::Value::Text("sig".into()),
                ciborium::value::Value::Bytes(vec![2]),
            ),
        ]),
        &mut duplicate,
    )
    .unwrap();
    assert!(decode_signed_envelope_cbor(&duplicate).is_err());

    let unknown = encode_signed_fields(vec![
        field("vc_canon", vec![1]),
        field("verification_key", verification_key_bytes()),
        field("sig", vec![2]),
        field("unexpected", vec![3]),
    ]);
    assert!(decode_signed_envelope_cbor(&unknown).is_err());

    let mut trailing = signed_fields(vec![1], verification_key_bytes(), vec![2]);
    assert!(decode_signed_envelope_cbor(&trailing).is_ok());
    trailing.push(0_u8);
    assert!(decode_signed_envelope_cbor(&trailing).is_err());
}

#[test]
fn signed_envelope_decoder_rejects_unknown_verification_key_fields() {
    use reallyme_credential::committed::error::VcError;

    let mut key = verification_key_bytes();
    key.extend_from_slice(&[0x20, 1]); // Unknown PublicKeyRef field 4.
    let encoded = signed_fields(vec![1], key, vec![2]);
    assert!(
        ((decode_signed_envelope_cbor(&encoded))
            .err()
            .map(IdentityReason::from)
            == Some(IdentityReason::from(VcError::InvalidCredential)))
    );
}

#[test]
fn signed_envelope_decoder_enforces_each_field_boundary() {
    let key = verification_key_bytes();

    for invalid in [
        signed_fields(Vec::new(), key.clone(), vec![1]),
        signed_fields(vec![1], key.clone(), Vec::new()),
        signed_fields(
            vec![1; MAX_CANONICAL_CREDENTIAL_BYTES + 1],
            key.clone(),
            vec![1],
        ),
        signed_fields(vec![1], key.clone(), vec![1; MAX_SIGNATURE_BYTES + 1]),
    ] {
        assert!(decode_signed_envelope_cbor(&invalid).is_err());
    }

    for valid in [
        signed_fields(
            vec![1; MAX_CANONICAL_CREDENTIAL_BYTES],
            key.clone(),
            vec![1],
        ),
        signed_fields(vec![1], key, vec![1; MAX_SIGNATURE_BYTES]),
    ] {
        assert!(decode_signed_envelope_cbor(&valid).is_ok());
    }
}

#[test]
fn signed_envelope_decoder_rejects_duplicate_required_fields() {
    let key = verification_key_bytes();
    let cases = [
        vec![
            field("vc_canon", vec![1]),
            field("vc_canon", vec![2]),
            field("verification_key", key.clone()),
            field("sig", vec![3]),
        ],
        vec![
            field("vc_canon", vec![1]),
            field("verification_key", key.clone()),
            field("verification_key", key.clone()),
            field("sig", vec![3]),
        ],
        vec![
            field("vc_canon", vec![1]),
            field("verification_key", key),
            field("sig", vec![3]),
            field("sig", vec![4]),
        ],
    ];

    for duplicate in cases {
        assert!(decode_signed_envelope_cbor(&encode_signed_fields(duplicate)).is_err());
    }
}

#[test]
fn signed_envelope_encoder_rejects_non_signing_algorithm() {
    let (_public_key, private_key) = generate_keypair(CryptoAlgorithm::Ed25519).unwrap();
    let mut claims = BTreeMap::new();
    claims.insert(
        "email".into(),
        serde_json::from_value::<reallyme_ssi_proto::generated::json::JsonValue>(
            serde_json::json!("alice@example.com"),
        )
        .unwrap(),
    );
    let mut issued = issue_credential(
        base_input(),
        &claims,
        CryptoAlgorithm::Ed25519,
        &private_key,
        &mut OsSaltRng,
    )
    .unwrap();

    assert!(encode_signed_envelope_cbor(&issued.envelope).is_ok());
    let key = &mut issued.envelope.issuer_signature.verification_key;
    let signing_bytes = reallyme_credential_claims::public_key_bytes(key).unwrap();
    key.alg = CredentialAlgorithm::X25519;
    // The raw field has the same serialization and length for X25519 and
    // Ed25519. Only the signature boundary can decide which use is allowed.
    assert_eq!(
        reallyme_credential_claims::public_key_bytes(key).unwrap(),
        signing_bytes
    );
    assert_eq!(
        encode_signed_envelope_cbor(&issued.envelope)
            .err()
            .map(IdentityReason::from),
        Some(IdentityReason::from(
            reallyme_credential::committed::error::VcError::InvalidCredential
        ))
    );
}

#[test]
fn signed_envelope_decoder_keeps_fragmented_byte_strings() {
    let mut encoded = vec![
        0xbf, // Indefinite map.
        0x7f, 0x62, b'v', b'c', 0x66, b'_', b'c', b'a', b'n', b'o', b'n', 0xff, 0x5f, 0x41, 0x01,
        0x41, 0x02, 0xff,
    ];
    // Encode the other entries with the same values as a definite envelope,
    // leaving the fragmented key and payload in their exact received form.
    for entry in [
        field("verification_key", verification_key_bytes()),
        field("sig", vec![3]),
    ] {
        ciborium::ser::into_writer(&entry.0, &mut encoded).unwrap();
        ciborium::ser::into_writer(&entry.1, &mut encoded).unwrap();
    }
    encoded.push(0xff);
    let (payload, signature) = decode_signed_envelope_cbor(&encoded).unwrap();
    assert_eq!(payload, [1, 2]);
    assert_eq!(signature.raw_rs, [3]);
}

#[test]
fn previously_signed_v1_canonical_vector_still_verifies() {
    fn fixture_hex(value: &str) -> Vec<u8> {
        let (pairs, remainder) = value.as_bytes().as_chunks::<2>();
        assert!(remainder.is_empty());
        pairs
            .iter()
            .map(|pair| {
                let digits = std::str::from_utf8(pair).expect("hex fixture text");
                u8::from_str_radix(digits, 16).expect("hex fixture bytes")
            })
            .collect()
    }

    let corpus: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/canonical.json")).expect("v1 vector corpus");
    let canonical_bytes = fixture_hex(
        corpus
            .pointer("/cases/0/expected/canonical_payload_hex")
            .and_then(serde_json::Value::as_str)
            .expect("frozen v1 CBOR payload"),
    );
    // The signature was produced once over these fixture bytes using the
    // Ed25519 key from RFC 8032 test vector 1.
    let public_key =
        fixture_hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    let signature = fixture_hex(concat!(
        "710da83cd19e4732ae8b1bc91f726ef7595ca567734356cd7dbbc5191bb78ea36a",
        "c9694730bc7f1ab03be22e08b4506a1dcca262107cd873336f900b94eef40f"
    ));
    let mut key = ed25519_key("did:test:issuer#key-1", 2);
    key.public_key = PublicKeyRepresentation::Raw {
        serialization: RawPublicKeySerialization::FixedWidth,
        bytes: public_key.clone(),
    };
    let envelope = signed_fields(
        canonical_bytes.clone(),
        public_key_ref_to_proto(&key).encode_to_vec(),
        signature.clone(),
    );
    let (verified_bytes, decoded) =
        decode_signed_envelope_cbor(&envelope).expect("previously signed v1 envelope");
    assert_eq!(verified_bytes, canonical_bytes);
    assert_eq!(decoded.raw_rs, signature);
    verify(
        CryptoAlgorithm::Ed25519,
        &public_key,
        &verified_bytes,
        &decoded.raw_rs,
    )
    .expect("previous v1 signature still verifies");
}
