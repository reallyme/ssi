// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Edition-specific encoding predicates over shared codec receipts.

use reallyme_codec::cbor::general::{
    validate_exact, FloatPolicy, Frame, LengthPolicy, Limits, MajorType, MapOrdering, Profile,
    Serialization,
};

use crate::{MdocEnvelopeError, MdocValidationProfile};

fn encoding_profile(profile: MdocValidationProfile) -> Result<Profile, MdocEnvelopeError> {
    match profile {
        MdocValidationProfile::Iso18013_5_2021 => Profile::new(
            Serialization::Received,
            LengthPolicy::DefiniteOnly,
            FloatPolicy::All,
            MapOrdering::Received,
        )
        .map_err(|_| MdocEnvelopeError::Cbor),
        MdocValidationProfile::Edition2Draft => Ok(Profile::preferred()),
    }
}

pub(crate) fn validate_cbor_encoding(
    bytes: &[u8],
    profile: MdocValidationProfile,
) -> Result<(), MdocEnvelopeError> {
    crate::cbor::scan_received_limits(bytes)?;
    let receipt = validate_exact(bytes, encoding_profile(profile)?, Limits::default())
        .map_err(|_| MdocEnvelopeError::Cbor)?;
    validate_headers(receipt.frame(), profile, 0, &mut 0)
}

pub(crate) fn validate_tagged_encoding(
    bytes: &[u8],
    profile: MdocValidationProfile,
) -> Result<(), MdocEnvelopeError> {
    crate::cbor::scan_received_limits(bytes)?;
    let selected = encoding_profile(profile)?;
    let outer =
        validate_exact(bytes, selected, Limits::default()).map_err(|_| MdocEnvelopeError::Cbor)?;
    let mut nodes = 0;
    validate_headers(outer.frame(), profile, 0, &mut nodes)?;
    let tagged = outer
        .frame()
        .tagged_bytes()
        .map_err(|_| MdocEnvelopeError::Cbor)?;
    if tagged.tag() != crate::ENCODED_CBOR_DATA_ITEM_TAG {
        return Err(MdocEnvelopeError::Cbor);
    }
    crate::cbor::scan_received_limits(tagged.payload_bytes())?;
    let inner = tagged
        .validate_embedded(selected, Limits::default())
        .map_err(|_| MdocEnvelopeError::Cbor)?;
    // Account for the tag and bstr when bounding the embedded model. Unknown
    // application tags within that model retain their opaque byte semantics.
    validate_headers(inner.frame(), profile, 2, &mut nodes)
}

fn validate_headers(
    frame: &Frame<'_>,
    profile: MdocValidationProfile,
    depth: usize,
    nodes: &mut usize,
) -> Result<(), MdocEnvelopeError> {
    *nodes = nodes.checked_add(1).ok_or(MdocEnvelopeError::Cbor)?;
    if depth > crate::MAX_MDOC_CBOR_DEPTH || *nodes > crate::MAX_MDOC_CBOR_ITEMS {
        return Err(MdocEnvelopeError::Cbor);
    }
    let major = frame.header().major_type();
    // ISO/IEC 18013-5:2021 §8.1 requires shortest arguments for major
    // types 0–5. Wider tag and floating-point encodings remain distinct
    // from the edition-2 DIS §8.3 preferred-serialization requirement.
    if profile == MdocValidationProfile::Iso18013_5_2021
        && matches!(
            major,
            MajorType::Unsigned
                | MajorType::Negative
                | MajorType::Bytes
                | MajorType::Text
                | MajorType::Array
                | MajorType::Map
        )
        && frame.header().has_preferred_argument() != Some(true)
    {
        return Err(MdocEnvelopeError::Cbor);
    }
    if matches!(major, MajorType::Array | MajorType::Map | MajorType::Tag) {
        let next_depth = depth.checked_add(1).ok_or(MdocEnvelopeError::Cbor)?;
        for child in frame.children().map_err(|_| MdocEnvelopeError::Cbor)? {
            validate_headers(
                &child.map_err(|_| MdocEnvelopeError::Cbor)?,
                profile,
                next_depth,
                nodes,
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "validate_iso_encoding_tests.rs"]
mod tests;
