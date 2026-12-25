// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wire projections use codec spans, never a search for coincidentally equal bytes.

use reallyme_codec::cbor::general::{
    encode, frame_exact, Frame, LengthPolicy, Limits, MajorType, MapEntry, Profile, ValueRef,
};
use zeroize::Zeroizing;

use crate::{IssuerSigned, IssuerSignedItemBytes, MdocEnvelopeError, MdocInvalidInputReason};

fn malformed() -> MdocEnvelopeError {
    MdocEnvelopeError::InvalidInput(MdocInvalidInputReason::MalformedIssuerSignedDocument)
}

pub(crate) fn frame(bytes: &[u8]) -> Result<Frame<'_>, MdocEnvelopeError> {
    // The existing scanner supplies SSI's more restrictive per-container limits.
    crate::cbor::scan_received_limits(bytes)?;
    frame_exact(bytes, Limits::default(), LengthPolicy::AllowIndefinite)
        .map_err(|_| MdocEnvelopeError::Cbor)
}

pub(crate) fn member<'a>(
    map: &Frame<'a>,
    name: &str,
) -> Result<Option<Frame<'a>>, MdocEnvelopeError> {
    if map.header().major_type() != MajorType::Map {
        return Err(malformed());
    }
    let mut children = map.children().map_err(|_| malformed())?;
    let mut found = None;
    while let Some(key) = children.next() {
        let key = key.map_err(|_| malformed())?;
        let value = children
            .next()
            .ok_or_else(malformed)?
            .map_err(|_| malformed())?;
        if text(&key)?.as_str() == name {
            if found.is_some() {
                return Err(malformed());
            }
            found = Some(value);
        }
    }
    Ok(found)
}

pub(crate) fn decode_item(bytes: &[u8]) -> Result<IssuerSignedItemBytes, MdocEnvelopeError> {
    let value = crate::cbor::cbor_bytes_to_value(bytes)?;
    let ciborium::value::Value::Tag(crate::ENCODED_CBOR_DATA_ITEM_TAG, inner) = value.as_value()
    else {
        return Err(malformed());
    };
    let ciborium::value::Value::Bytes(payload) = inner.as_ref() else {
        return Err(malformed());
    };
    Ok(IssuerSignedItemBytes::with_received(
        payload.clone(),
        bytes.to_vec(),
    ))
}

pub(crate) fn encode_item(
    item: &IssuerSignedItemBytes,
) -> Result<Zeroizing<Vec<u8>>, MdocEnvelopeError> {
    if item.tag != crate::ENCODED_CBOR_DATA_ITEM_TAG {
        return Err(malformed());
    }
    if let Some(received) = item.received_cbor() {
        let decoded = decode_item(received)?;
        if decoded.bstr != item.bstr {
            return Err(malformed());
        }
        return Ok(Zeroizing::new(received.to_vec()));
    }
    let payload = ValueRef::Bytes(&item.bstr);
    let encoded = encode(
        &ValueRef::Tag(item.tag, &payload),
        Profile::received(),
        Limits::default(),
    )
    .map_err(|_| MdocEnvelopeError::Cbor)?;
    Ok(Zeroizing::new(encoded.as_bytes().to_vec()))
}

pub(crate) fn retain_issuer(
    issuer: &mut IssuerSigned,
    received: &Frame<'_>,
) -> Result<(), MdocEnvelopeError> {
    let auth = member(received, "issuerAuth")?.ok_or_else(malformed)?;
    // Replacement wipes the earlier semantic projection before transferring
    // the exact embedded COSE bytes into the document's zeroizing owner.
    zeroize::Zeroize::zeroize(&mut issuer.issuer_auth);
    issuer.issuer_auth.extend_from_slice(auth.received_bytes());
    if let Some(namespaces) = &mut issuer.name_spaces {
        let source = member(received, "nameSpaces")?.ok_or_else(malformed)?;
        let mut entries = source.children().map_err(|_| malformed())?;
        while let Some(namespace) = entries.next() {
            let namespace = namespace.map_err(|_| malformed())?;
            let items = entries
                .next()
                .ok_or_else(malformed)?
                .map_err(|_| malformed())?;
            let target = namespaces
                .get_mut(text(&namespace)?.as_str())
                .ok_or_else(malformed)?;
            if items.header().major_type() != MajorType::Array {
                return Err(malformed());
            }
            let mut originals = items.children().map_err(|_| malformed())?;
            for item in target {
                let original = originals
                    .next()
                    .ok_or_else(malformed)?
                    .map_err(|_| malformed())?;
                *item = decode_item(original.received_bytes())?;
            }
            if originals.next().is_some() {
                return Err(malformed());
            }
        }
    }
    Ok(())
}

pub(crate) fn encode_issuer(
    issuer: &IssuerSigned,
) -> Result<Zeroizing<Vec<u8>>, MdocEnvelopeError> {
    let value = crate::cbor::cbor_bytes_to_value(&issuer.issuer_auth)?;
    crate::cbor::validate_embedded_cose_sign1(&value, MdocEnvelopeError::Cbor)?;
    let auth = frame(&issuer.issuer_auth)?;
    let mut storage = Vec::new();
    if let Some(namespaces) = &issuer.name_spaces {
        for (namespace, items) in namespaces {
            let encoded = items
                .iter()
                .map(IssuerSignedItemBytes::encoded_cbor)
                .collect::<Result<Vec<_>, _>>()?;
            storage.push((namespace.as_str(), encoded));
        }
    }
    let frames = storage
        .iter()
        .map(|(_, items)| {
            items
                .iter()
                .map(|item| frame(item))
                .collect::<Result<Vec<_>, _>>()
        })
        .collect::<Result<Vec<_>, _>>()?;
    let arrays: Vec<Vec<_>> = frames
        .iter()
        .map(|items| items.iter().map(ValueRef::Received).collect())
        .collect();
    let namespaces: Vec<_> = storage
        .iter()
        .zip(&arrays)
        .map(|((name, _), items)| MapEntry::new(ValueRef::Text(name), ValueRef::Array(items)))
        .collect();
    let mut entries = Vec::new();
    if issuer.name_spaces.is_some() {
        entries.push(MapEntry::new(
            ValueRef::Text("nameSpaces"),
            ValueRef::Map(&namespaces),
        ));
    }
    entries.push(MapEntry::new(
        ValueRef::Text("issuerAuth"),
        ValueRef::Received(&auth),
    ));
    let encoded = encode(
        &ValueRef::Map(&entries),
        Profile::received(),
        Limits::default(),
    )
    .map_err(|_| MdocEnvelopeError::Cbor)?;
    Ok(Zeroizing::new(encoded.as_bytes().to_vec()))
}

pub(crate) fn encode_response(
    response: &crate::MdocDeviceResponse,
) -> Result<Zeroizing<Vec<u8>>, MdocEnvelopeError> {
    let mut storage = Vec::new();
    for document in &response.documents {
        let issuer = encode_issuer(&document.issuer_signed.issuer_signed)?;
        let device = crate::cbor::encode_device_signed(&document.device_signed)?;
        storage.push((issuer, device));
    }
    let frames = storage
        .iter()
        .map(|(issuer, device)| Ok((frame(issuer)?, frame(device)?)))
        .collect::<Result<Vec<_>, MdocEnvelopeError>>()?;
    let documents: Vec<_> = response
        .documents
        .iter()
        .zip(&frames)
        .map(|(document, (issuer, device))| {
            [
                MapEntry::new(
                    ValueRef::Text("docType"),
                    ValueRef::Text(&document.doc_type),
                ),
                MapEntry::new(ValueRef::Text("issuerSigned"), ValueRef::Received(issuer)),
                MapEntry::new(ValueRef::Text("deviceSigned"), ValueRef::Received(device)),
            ]
        })
        .collect();
    let documents: Vec<_> = documents
        .iter()
        .map(|entries| ValueRef::Map(entries))
        .collect();
    let entries = [
        MapEntry::new(ValueRef::Text("version"), ValueRef::Text(&response.version)),
        MapEntry::new(ValueRef::Text("documents"), ValueRef::Array(&documents)),
        MapEntry::new(
            ValueRef::Text("status"),
            ValueRef::Unsigned(response.status),
        ),
    ];
    let encoded = encode(
        &ValueRef::Map(&entries),
        Profile::received(),
        Limits::default(),
    )
    .map_err(|_| MdocEnvelopeError::Cbor)?;
    Ok(Zeroizing::new(encoded.as_bytes().to_vec()))
}

pub(crate) fn text(frame: &Frame<'_>) -> Result<Zeroizing<String>, MdocEnvelopeError> {
    if frame.header().major_type() != MajorType::Text {
        return Err(malformed());
    }
    let mut output = Zeroizing::new(String::new());
    output
        .try_reserve_exact(frame.received_bytes().len())
        .map_err(|_| malformed())?;
    for chunk in frame.string_chunks().map_err(|_| malformed())? {
        let chunk = chunk.map_err(|_| malformed())?;
        let chunk = std::str::from_utf8(chunk).map_err(|_| malformed())?;
        let length = output
            .len()
            .checked_add(chunk.len())
            .ok_or_else(malformed)?;
        if length > crate::MAX_MDOC_CBOR_INPUT_BYTES {
            return Err(malformed());
        }
        output.push_str(chunk);
    }
    Ok(output)
}
