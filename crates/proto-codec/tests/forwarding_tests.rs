// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact wire forwarding and strict verification admission.

#![allow(clippy::expect_used)]

use buffa::{DecodeError, DecodeOptions, Message};
use reallyme_ssi_proto::generated::proto::identity::{
    credential::v1::CredentialEnvelope,
    presentation::v1::{presentation::Kind, MdocPresentation, Presentation},
    status::v1::StatusList,
};
use reallyme_ssi_proto_codec::{
    forwarding::{
        retain_credential_envelope, retain_presentation, retain_status_list,
        ProtobufForwardingError,
    },
    presentation::{decode_proto, VpProtoError, MAX_MDOC_DEVICE_RESPONSE_BYTES},
};
use zeroize::ZeroizeOnDrop;

const UNKNOWN_FIELD: &[u8] = b"\xa0\x06\x81\x00";
// The unknown field comes before a known field inside the mdoc. Its length
// uses a non-minimal encoding to detect normalization as well as data loss.
const PRESENTATION_WITH_NESTED_UNKNOWN: &[u8] = b"\x1a\x07\x4a\x81\x00z\x0a\x01\xa0";

fn assert_wiping_owner(_: &impl ZeroizeOnDrop) {}

#[test]
fn relay_preserves_the_original_presentation_and_verification_rejects_extensions() {
    let received = [UNKNOWN_FIELD, PRESENTATION_WITH_NESTED_UNKNOWN].concat();
    let frame = retain_presentation(&received).expect("presentation framing is valid");
    assert_wiping_owner(&frame);
    assert_eq!(frame.as_bytes(), received);
    assert_eq!(format!("{frame:?}"), "ForwardedProtobuf([REDACTED])");

    for bytes in [received.as_slice(), PRESENTATION_WITH_NESTED_UNKNOWN] {
        assert!(matches!(decode_proto(bytes), Err(VpProtoError::Decode)));
    }

    let future_variant = b"\xa2\x06\x01z";
    let frame = retain_presentation(future_variant).expect("future presentation can be relayed");
    assert_eq!(frame.as_bytes(), future_variant);
    assert!(matches!(
        decode_proto(future_variant),
        Err(VpProtoError::Decode)
    ));
}

#[test]
fn relay_preserves_interleaved_and_nested_credential_and_status_fields() {
    // Credential issuer_reference contains a DID and an unknown field.
    let credential = b"\x12\x03old\xa0\x06\x81\x00\x22\x09\x4a\x81\x00z\x0a\x03did\x12\x03new";
    // Status signature contains its algorithm and an unknown field.
    let status = b"\x0a\x03old\xa0\x06\x81\x00\x42\x06\x4a\x81\x00z\x08\x01\x0a\x03new";
    let envelope = retain_credential_envelope(credential, credential.len())
        .expect("credential framing is valid");
    let list = retain_status_list(status, status.len()).expect("status framing is valid");
    assert_wiping_owner(&envelope);
    assert_wiping_owner(&list);
    assert_eq!(envelope.as_bytes(), credential);
    assert_eq!(list.as_bytes(), status);

    let strict = DecodeOptions::new().reject_unknown_fields();
    assert!(matches!(
        strict.decode_from_slice::<CredentialEnvelope>(credential),
        Err(DecodeError::UnknownFieldLimitExceeded)
    ));
    assert!(matches!(
        strict.decode_from_slice::<StatusList>(status),
        Err(DecodeError::UnknownFieldLimitExceeded)
    ));
}

#[test]
fn relay_rejects_bad_framing_and_applies_resource_limits() {
    let truncated_nested = b"\x1a\x03\x4a\x03z";
    assert_eq!(
        retain_presentation(truncated_nested).err(),
        Some(ProtobufForwardingError::InvalidWire)
    );
    assert_eq!(
        retain_status_list(UNKNOWN_FIELD, 1).err(),
        Some(ProtobufForwardingError::ResourceLimit)
    );
    assert_eq!(
        retain_credential_envelope(UNKNOWN_FIELD, usize::MAX)
            .expect("large requested cap is clamped to the wire maximum")
            .as_bytes(),
        UNKNOWN_FIELD
    );

    const OVERSIZE_RESPONSE: usize = MAX_MDOC_DEVICE_RESPONSE_BYTES + 1;
    let mdoc = MdocPresentation::default().with_device_response(vec![0; OVERSIZE_RESPONSE]);
    let presentation = Presentation::default().with_kind(Kind::Mdoc(Box::new(mdoc)));
    let wire = presentation.encode_to_vec();
    assert_eq!(
        retain_presentation(&wire).err(),
        Some(ProtobufForwardingError::ResourceLimit)
    );
}

#[test]
fn forwarding_enforces_recursion_limits_on_unknown_groups() {
    let mut nested = b"\xa3\x06".repeat(65);
    nested.extend_from_slice(&b"\xa4\x06".repeat(65));
    assert_eq!(
        retain_status_list(&nested, nested.len()).err(),
        Some(ProtobufForwardingError::ResourceLimit)
    );
}
