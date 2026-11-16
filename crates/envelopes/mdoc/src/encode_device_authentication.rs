// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Construct ISO authentication framing while borrowing received components.

use reallyme_codec::cbor::general::{encode, Limits, MajorType, Profile, ValueRef};

use super::{DeviceAuthenticationInput, DEVICE_AUTHENTICATION_CONTEXT};
use crate::{MdocEnvelopeError, MdocInvalidInputReason, ENCODED_CBOR_DATA_ITEM_TAG};

pub(super) fn encode_authentication(
    input: &DeviceAuthenticationInput<'_>,
) -> Result<zeroize::Zeroizing<Vec<u8>>, MdocEnvelopeError> {
    let invalid_transcript =
        || MdocEnvelopeError::InvalidInput(MdocInvalidInputReason::InvalidSessionTranscript);
    let invalid_namespaces =
        || MdocEnvelopeError::InvalidInput(MdocInvalidInputReason::InvalidDeviceNameSpaces);
    let transcript = crate::received_cbor::frame(input.session_transcript_cbor)
        .map_err(|_| invalid_transcript())?;
    let namespaces = crate::received_cbor::frame(input.device_name_spaces_cbor)
        .map_err(|_| invalid_namespaces())?;
    // A caller retaining the received DeviceNameSpacesBytes can supply the
    // complete wrapper. The historical map input still receives a tag-24
    // wrapper, with its inner bytes preserved exactly in both cases.
    let raw_namespaces = ValueRef::Bytes(input.device_name_spaces_cbor);
    let wrapped_namespaces = if namespaces.header().major_type() == MajorType::Map {
        ValueRef::Tag(ENCODED_CBOR_DATA_ITEM_TAG, &raw_namespaces)
    } else {
        let tagged = namespaces
            .tagged_bytes()
            .map_err(|_| invalid_namespaces())?;
        if tagged.tag() != ENCODED_CBOR_DATA_ITEM_TAG {
            return Err(invalid_namespaces());
        }
        let inner = tagged
            .validate_embedded(Profile::received(), Limits::default())
            .map_err(|_| invalid_namespaces())?;
        if inner.frame().header().major_type() != MajorType::Map {
            return Err(invalid_namespaces());
        }
        ValueRef::Received(&namespaces)
    };
    let fields = [
        ValueRef::Text(DEVICE_AUTHENTICATION_CONTEXT),
        ValueRef::Received(&transcript),
        ValueRef::Text(input.doc_type),
        wrapped_namespaces,
    ];
    let authentication = encode(
        &ValueRef::Array(&fields),
        Profile::received(),
        Limits::default(),
    )
    .map_err(|_| MdocEnvelopeError::Cbor)?;
    // ISO DeviceAuthenticationBytes authenticates tag 24 over this exact
    // inner encoding. Both codec outputs own and wipe partial allocations.
    let authentication = ValueRef::Bytes(authentication.as_bytes());
    let output = encode(
        &ValueRef::Tag(ENCODED_CBOR_DATA_ITEM_TAG, &authentication),
        Profile::received(),
        Limits::default(),
    )
    .map_err(|_| MdocEnvelopeError::Cbor)?;
    Ok(zeroize::Zeroizing::new(output.as_bytes().to_vec()))
}
