// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Compatibility, strict admission, and exact-byte relay for did:me documents.

use buffa::{DecodeOptions, Message, MessageField};
use buffa_types::sensitive::{__buffa::oneof::value::Kind, ListValue, Value};
use reallyme_ssi_proto::generated::proto::meid::did::v1::{DIDDocument, UpdatePolicy};
use reallyme_ssi_proto_codec::{
    did::{
        decode_proto, decode_sensitive_did_document, decode_sensitive_proto, encode_proto,
        DidProtoCodecError, MAX_DID_PROTO_MESSAGE_BYTES,
    },
    forwarding::{retain_did_document, ProtobufForwardingError},
};
use zeroize::{Zeroize, ZeroizeOnDrop};

fn assert_wiping_owner(_: &impl ZeroizeOnDrop) {}

// Build the generated wiping owner before assigning fixture fields.
macro_rules! did_proto_fixture {
    ($($field:ident: $value:expr),* $(,)?) => {{
        let mut fixture = DIDDocument::default();
        $(fixture.$field = $value;)*
        fixture
    }};
}

#[test]
fn guarded_decode_matches_existing_did_wire_types() -> Result<(), DidProtoCodecError> {
    let original = did_proto_fixture! {
        id: "did:me:private-identifier".to_owned().into(),
        context: vec!["https://example.invalid/context".into()].into(),
        controller: MessageField::some(Value::from("did:me:controller".to_owned())),
        core_cbor: vec![1, 2, 3].into(),
        update_policy: MessageField::some(UpdatePolicy::default())
    };
    let wire = encode_proto(&original)?;
    let mut protected = decode_sensitive_proto(&wire)?;
    assert_wiping_owner(&protected);
    assert_eq!(protected.id.as_ref(), original.id);
    assert_eq!(protected.encode_to_vec(), wire);
    assert!(!format!("{protected:?}").contains("private-identifier"));
    assert_eq!(decode_proto(&wire)?, original);

    let domain = decode_sensitive_did_document(&wire)?;
    assert_wiping_owner(&domain);
    assert_eq!(domain.as_document().id, original.id);
    assert_eq!(domain.into_document().id, original.id);

    protected.zeroize();
    assert!(protected.id.is_empty());
    assert!(protected.core_cbor.is_empty());
    assert!(protected.context.is_empty());
    assert!(!protected.controller.is_set());
    Ok(())
}

#[test]
fn relay_preserves_nested_unknown_fields_and_nonminimal_encodings(
) -> Result<(), ProtobufForwardingError> {
    // The controller's unknown field precedes its known string, and uses a
    // non-minimal length encoding. The final ID also repeats the first one.
    let nested = b"\x0a\x03old\x12\x09\x4a\x81\x00z\x1a\x03did\x0a\x03new";
    let top_level_unknown = b"\xa0\x06\x81\x00";
    for wire in [
        nested.as_slice(),
        &[top_level_unknown, nested.as_slice()].concat(),
    ] {
        let forwarded = retain_did_document(wire)?;
        assert_wiping_owner(&forwarded);
        assert_eq!(forwarded.as_bytes(), wire);
        assert_eq!(format!("{forwarded:?}"), "ForwardedProtobuf([REDACTED])");
        assert_eq!(
            decode_proto(wire).err(),
            Some(DidProtoCodecError::DecodeFailed)
        );
        assert_eq!(
            decode_sensitive_proto(wire).err(),
            Some(DidProtoCodecError::DecodeFailed)
        );
    }
    Ok(())
}

#[test]
fn decoded_did_preserves_last_singular_value_for_known_fields() -> Result<(), DidProtoCodecError> {
    let wire = b"\x0a\x03old\x0a\x83\x00new";
    assert_eq!(decode_proto(wire)?.id, "new");
    assert_eq!(decode_sensitive_proto(wire)?.id.as_ref(), "new");
    Ok(())
}

#[test]
fn compatibility_view_preserves_protobuf_submessage_merge_rules() -> Result<(), DidProtoCodecError>
{
    let with_controller = |label: &str| {
        did_proto_fixture! {
            controller: MessageField::some(Value {
                kind: Some(Kind::ListValue(Box::new(ListValue {
                    values: vec![Value::from(label.to_owned())].into(),
                }))),

            })
        }
    };
    let mut wire = with_controller("first").encode_to_vec();
    wire.extend_from_slice(&with_controller("second").encode_to_vec());
    let expected: DIDDocument = DecodeOptions::new()
        .reject_unknown_fields()
        .decode_from_slice(&wire)
        .map_err(|_| DidProtoCodecError::DecodeFailed)?;
    assert_eq!(decode_proto(&wire)?, expected);
    assert_eq!(
        decode_sensitive_proto(&wire)?.encode_to_vec(),
        expected.encode_to_vec()
    );
    Ok(())
}

#[test]
fn malformed_suffixes_and_oversized_did_frames_fail_closed() {
    let bad_utf8 = b"\x0a\x03old\x0a\x01\xff";
    let truncated_controller = b"\x0a\x03old\x12\x03\x1a\x03x";
    for wire in [bad_utf8.as_slice(), truncated_controller] {
        assert_eq!(
            retain_did_document(wire).err(),
            Some(ProtobufForwardingError::InvalidWire)
        );
        assert_eq!(
            decode_proto(wire).err(),
            Some(DidProtoCodecError::DecodeFailed)
        );
        assert_eq!(
            decode_sensitive_proto(wire).err(),
            Some(DidProtoCodecError::DecodeFailed)
        );
    }
    let mut nested = b"\xa3\x06".repeat(33);
    nested.extend_from_slice(&b"\xa4\x06".repeat(33));
    assert_eq!(
        retain_did_document(&nested).err(),
        Some(ProtobufForwardingError::ResourceLimit)
    );

    let oversized = did_proto_fixture! {
        core_cbor: vec![0; MAX_DID_PROTO_MESSAGE_BYTES].into()
    };
    assert_eq!(
        encode_proto(&oversized),
        Err(DidProtoCodecError::MessageTooLarge)
    );
    let oversized_wire = oversized.encode_to_vec();
    assert_eq!(
        retain_did_document(&oversized_wire).err(),
        Some(ProtobufForwardingError::ResourceLimit)
    );
    assert_eq!(
        decode_proto(&oversized_wire).err(),
        Some(DidProtoCodecError::MessageTooLarge)
    );
    assert_eq!(
        decode_sensitive_proto(&oversized_wire).err(),
        Some(DidProtoCodecError::MessageTooLarge)
    );
}
