// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Test coverage for this crate.
#![allow(missing_docs)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::panic)]
#![allow(clippy::expect_used)]

use buffa_types::sensitive::{__buffa::oneof::value::Kind, ListValue, Value};
use reallyme_codec::base64url::{base64url_to_bytes, bytes_to_base64url};
use reallyme_codec::cbor::{encode_dag_cbor, CborValue};
use reallyme_did_types::{Controller, DIDDocument, Service, UpdatePolicy};
use reallyme_ssi_proto::generated::proto::meid::did::v1::{
    DIDDocument as PbDIDDocument, UpdatePolicy as PbUpdatePolicy,
};
use reallyme_ssi_proto_codec::did::{
    decode_proto, encode_proto, json_to_proto, proto_to_json, DidProtoCodecError,
    MAX_DID_PROTO_MESSAGE_BYTES,
};

// DID documents erase their owned identity data on drop. Rust therefore disallows
// struct-update syntax; this test-only constructor keeps fixtures readable without
// bypassing the production destructor.
macro_rules! did_document {
    ($($field:ident: $value:expr),+ $(,)?) => {{
        let mut document = DIDDocument::default();
        $(document.$field = $value;)+
        document
    }};
}

/// Minimal update policy helper
fn minimal_policy() -> UpdatePolicy {
    UpdatePolicy {
        allowed_verification_methods: vec!["#ed25519".into()],
        threshold: None,
    }
}

fn controller_value(controller: &str) -> Option<Value> {
    Some(Value {
        kind: Some(Kind::StringValue(controller.to_string().into())),
    })
}

//
// -----------------------------------------------------------------------------
// Proto3 default ↔ JSON absence invariants
// -----------------------------------------------------------------------------

// Build the generated wiping owner before assigning fixture fields.
macro_rules! did_proto_fixture {
    ($($field:ident: $value:expr),* $(,)?) => {{
        let mut fixture = PbDIDDocument::default();
        $(fixture.$field = $value;)*
        fixture
    }};
}

#[test]
fn proto_defaults_become_json_none() {
    let proto = did_proto_fixture! {
        id: "did:me:123".into(),
        controller: controller_value("did:me:123").into(),
        update_policy: PbUpdatePolicy::default().into()
    };

    let json = proto_to_json(&proto).unwrap();

    assert!(json.hardware_bound.is_none());
    assert!(json.biometric_protected.is_none());
    assert!(json.device_model.is_none());
    assert!(json.user_verification_method.is_none());
}

#[test]
fn false_bool_is_preserved() {
    let doc = did_document! {
        id: "did:me:123".into(),
        controller: Controller::Single("did:me:123".into()),
        hardware_bound: Some(false),
        core_cbor: bytes_to_base64url(&[0x01]), // valid
        current_core: "cid123".into(),
        update_policy: Some(minimal_policy()),
    };

    let back = proto_to_json(&json_to_proto(&doc).unwrap()).unwrap();

    assert_eq!(back.hardware_bound, Some(false));
}

//
// -----------------------------------------------------------------------------
// Forward-compatibility invariants
// -----------------------------------------------------------------------------

#[test]
fn unknown_user_verification_string_is_preserved() {
    let proto = did_proto_fixture! {
        id: "did:me:123".into(),
        controller: controller_value("did:me:123").into(),
        user_verification_method: Some("future-method".into()),
        update_policy: PbUpdatePolicy::default().into()
    };

    let json = proto_to_json(&proto).unwrap();
    assert_eq!(
        json.user_verification_method.as_deref(),
        Some("future-method")
    );
}

#[test]
fn missing_update_policy_is_rejected_symmetrically() {
    let proto = did_proto_fixture! {
        id: "did:me:123".into(),
        controller: controller_value("did:me:123").into()
    };

    assert_eq!(
        proto_to_json(&proto),
        Err(DidProtoCodecError::MissingRequiredField)
    );
}

//
// -----------------------------------------------------------------------------
// Canonical binary integrity invariants
// -----------------------------------------------------------------------------

#[test]
fn core_cbor_is_bit_exact_roundtrip() {
    // Construct a minimal canonical DID core object
    let cbor = CborValue::Map(vec![
        ("id".to_string(), CborValue::String("did:me:123".into())),
        ("sequence".to_string(), CborValue::Int(1)),
    ]);

    let cbor_bytes = encode_dag_cbor(&cbor).unwrap();

    let doc = did_document! {
        id: "did:me:123".into(),
        controller: Controller::Single("did:me:123".into()),
        core_cbor: bytes_to_base64url(&cbor_bytes),
        current_core: "cid123".into(),
        update_policy: Some(minimal_policy()),
    };

    let back = proto_to_json(&json_to_proto(&doc).unwrap()).unwrap();

    let out = base64url_to_bytes(&back.core_cbor).unwrap();
    assert_eq!(out, cbor_bytes);
}

#[test]
fn service_endpoint_json_is_preserved() {
    let doc = did_document! {
        id: "did:me:123".into(),
        controller: Controller::Single("did:me:123".into()),
        core_cbor: bytes_to_base64url(&[0x01]),
        current_core: "cid123".into(),
        update_policy: Some(minimal_policy()),
        service: vec![Service {
            id: "#svc".into(),
            service_type: "LinkedDomains".into(),
            service_endpoint: serde_json::from_value::<reallyme_ssi_proto::generated::json::JsonValue>(serde_json::json!({
                "origins": ["https://example.com"]
            })).unwrap(),
        }],
    };

    let back = proto_to_json(&json_to_proto(&doc).unwrap()).unwrap();

    assert_eq!(
        back.service[0].service_endpoint,
        doc.service[0].service_endpoint
    );
}

#[test]
fn minimal_proto_document_decodes() {
    let proto = did_proto_fixture! {
        id: "did:me:min".into(),
        controller: controller_value("did:me:min").into(),
        update_policy: PbUpdatePolicy::default().into()
    };

    let json = proto_to_json(&proto).unwrap();

    assert_eq!(json.id, "did:me:min");
    assert_eq!(json.controller, Controller::Single("did:me:min".into()));
}

#[test]
fn json_to_proto_is_deterministic() {
    let doc = did_document! {
        id: "did:me:123".into(),
        controller: Controller::Single("did:me:123".into()),
        core_cbor: "AAEC".into(),
        current_core: "cid123".into(),
        update_policy: Some(UpdatePolicy {
            allowed_verification_methods: vec!["#ed25519".into()],
            threshold: None,
        }),
    };

    let a = json_to_proto(&doc).unwrap();
    let b = json_to_proto(&doc).unwrap();

    assert_eq!(a, b);
}

#[test]
fn did_proto_rejects_truncated_buffa_message() {
    let proto = did_proto_fixture! {
        id: "did:me:truncated".into(),
        controller: controller_value("did:me:truncated").into()
    };
    let mut encoded = encode_proto(&proto).unwrap();
    encoded.truncate(encoded.len().saturating_sub(1));

    assert_eq!(
        decode_proto(encoded.as_slice()).unwrap_err(),
        DidProtoCodecError::DecodeFailed
    );
}

#[test]
fn did_proto_rejects_oversized_input_before_decoding() {
    let oversized = vec![0_u8; MAX_DID_PROTO_MESSAGE_BYTES + 1];

    assert_eq!(
        decode_proto(oversized.as_slice()).unwrap_err(),
        DidProtoCodecError::MessageTooLarge
    );
}

#[test]
fn did_proto_rejects_oversized_encoding() {
    let proto = did_proto_fixture! {
        id: "d".repeat(MAX_DID_PROTO_MESSAGE_BYTES).into()
    };

    assert_eq!(
        encode_proto(&proto).unwrap_err(),
        DidProtoCodecError::MessageTooLarge
    );
}

#[test]
fn did_proto_rejects_unknown_fields() {
    let proto = did_proto_fixture! {
        id: "did:me:unknown".into(),
        controller: controller_value("did:me:unknown").into()
    };
    let mut encoded = encode_proto(&proto).unwrap();
    // Field 1000, wire type varint, value 1.
    encoded.extend_from_slice(&[0xC0, 0x3E, 0x01]);

    assert_eq!(
        decode_proto(encoded.as_slice()).unwrap_err(),
        DidProtoCodecError::DecodeFailed
    );
}

#[test]
fn did_proto_rejects_excessive_value_nesting() {
    let mut nested = Value {
        kind: Some(Kind::StringValue("did:me:deep".into())),
    };
    for _ in 0..64 {
        nested = Value {
            kind: Some(Kind::ListValue(Box::new(ListValue {
                values: vec![nested].into(),
            }))),
        };
    }
    let proto = did_proto_fixture! {
        id: "did:me:deep".into(),
        controller: Some(nested).into()
    };
    let encoded = encode_proto(&proto).unwrap();

    assert_eq!(
        decode_proto(encoded.as_slice()).unwrap_err(),
        DidProtoCodecError::DecodeFailed
    );
}

#[test]
fn optional_text_roundtrip_preserves_explicit_empty_values() {
    let proto = did_proto_fixture! {
        id: "did:me:123".into(),
        controller: controller_value("did:me:123").into(),
        update_policy: PbUpdatePolicy::default().into(),
        device_model: Some("".into()),
        user_verification_method: Some("pin".into()),
        eudi_level_of_assurance: Some("high".into()),
        eudi_schema_version: Some("".into())
    };
    let json = proto_to_json(&proto).unwrap();
    let restored = json_to_proto(&json).unwrap();
    assert_eq!(restored.device_model, proto.device_model);
    assert_eq!(
        restored.user_verification_method,
        proto.user_verification_method
    );
    assert_eq!(
        restored.eudi_level_of_assurance,
        proto.eudi_level_of_assurance
    );
    assert_eq!(restored.eudi_schema_version, proto.eudi_schema_version);
}
