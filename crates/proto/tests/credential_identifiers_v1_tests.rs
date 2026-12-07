// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Frozen encodings for v1 credential identifier migration.

#![cfg(feature = "generated")]
#![allow(clippy::expect_used)]

use buffa::{DecodeOptions, Message};
use reallyme_ssi_proto::generated::proto::identity::credential::v1::{
    CredentialEnvelope, CredentialSubject, CredentialSubjectIdentifier, IssuerIdentifier,
};

const CASES: [(&str, &[u8]); 6] = [
    (r#"{"did":"did:x:y"}"#, b"\x0a\x07did:x:y"),
    (
        r#"{"x509Subject":{"certificateSha256":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}}"#,
        b"\x12\x22\x0a\x20\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01",
    ),
    (
        r#"{"publicKey":{"alg":"ALGORITHM_ED25519","raw":{"serialization":"RAW_PUBLIC_KEY_SERIALIZATION_FIXED_WIDTH","bytes":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}}}"#,
        b"\x1a\x28\x08\x01\x32\x24\x08\x01\x12\x20\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01",
    ),
    (r#"{"federationEntityId":"https://fed.example"}"#, b"\x22\x13https://fed.example"),
    (r#"{"opaqueIdentifier":"pairwise-test"}"#, b"\x2a\x0dpairwise-test"),
    (r#"{"uri":"urn:test:issuer"}"#, b"\x32\x0furn:test:issuer"),
];

#[test]
fn populated_identifiers_keep_their_binary_and_variant_json() {
    assert_eq!(
        IssuerIdentifier::TYPE_URL,
        "type.googleapis.com/identity.credential.v1.IssuerIdentifier"
    );
    assert_eq!(
        CredentialSubjectIdentifier::TYPE_URL,
        "type.googleapis.com/identity.credential.v1.CredentialSubjectIdentifier"
    );
    for (json, bytes) in CASES {
        let issuer: IssuerIdentifier = serde_json::from_str(json).expect("issuer JSON");
        let subject: CredentialSubjectIdentifier =
            serde_json::from_str(json).expect("subject JSON");
        assert_eq!(issuer.try_encode_to_vec().expect("issuer bytes"), bytes);
        assert_eq!(subject.try_encode_to_vec().expect("subject bytes"), bytes);
        let expected: serde_json::Value =
            serde_json::from_str(json).expect("expected identifier JSON");
        assert_eq!(serde_json::to_value(issuer).expect("issuer JSON"), expected);
        assert_eq!(
            serde_json::to_value(subject).expect("subject JSON"),
            expected
        );
    }
}

#[test]
fn v1_new_fields_keep_wire_tags_and_read_the_historical_subject_omission() {
    let camel = r#"{"issuerIdentifier":{"did":"did:x:y"},"credentialSubject":{"holderBinding":{"bearer":{}}}}"#;
    let snake = r#"{"issuer_identifier":{"did":"did:x:y"},"credential_subject":{"holder_binding":{"bearer":{}}}}"#;
    let wire = b"\x22\x09\x0a\x07did:x:y\x4a\x04\x12\x02\x1a\x00";
    let encoded = CredentialEnvelope::decode(&mut wire.as_slice()).expect("v1 credential");
    let camel = serde_json::from_str::<CredentialEnvelope>(camel).expect("canonical spelling");
    let snake = serde_json::from_str::<CredentialEnvelope>(snake).expect("protobuf spelling");
    assert_eq!(encoded, camel);
    assert_eq!(encoded, snake);
    assert_eq!(camel.try_encode_to_vec().expect("encode v1 envelope"), wire);

    let historical = b"\x0a\x02\x3a\x00\x12\x02\x1a\x00";
    let historical =
        CredentialSubject::decode(&mut historical.as_slice()).expect("historical subject omission");
    assert!(matches!(
        historical.credential_subject_identifier.as_option().and_then(|identifier| identifier.kind.as_ref()),
        Some(reallyme_ssi_proto::generated::proto::identity::credential::v1::credential_subject_identifier::Kind::OmittedIdentifier(_))
    ));
}

#[test]
fn rejects_legacy_json_wrong_role_and_competing_identifier_or_holder_arms() {
    for text in [
        r#"{"issuerReference":{"did":"did:x:y"}}"#,
        r#"{"issuerIdentifier":{"omittedIdentifier":{}}}"#,
        r#"{"issuerIdentifier":{"did":"did:x:y","uri":"urn:another"}}"#,
        r#"{"issuerIdentifier":{"did":"did:x:y"},"issuer_identifier":{"did":"did:y:z"}}"#,
        r#"{"credentialSubject":{"credentialSubjectIdentifier":{"pseudonym":"opaque"}}}"#,
        r#"{"credentialSubject":{"holderBinding":{"bearer":{},"claimsBased":{"claimIds":["holder"]}}}}"#,
    ] {
        assert!(serde_json::from_str::<CredentialEnvelope>(text).is_err());
    }
    // Tag 7 remains readable for a credential subject and is reserved for issuers.
    assert!(DecodeOptions::new()
        .reject_unknown_fields()
        .decode_from_slice::<IssuerIdentifier>(b"\x3a\x00")
        .is_err());
}
