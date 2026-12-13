// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! RFU values are validated as borrowed CBOR and remain in the signed payload.
//! Only known fields enter the older semantic tree adapter. In particular, an
//! unknown field must not fail merely because that adapter lacks a CBOR scalar.

use reallyme_codec::cbor::general::{
    encode, validate_exact, EncodedCbor, Limits, MajorType, MapEntry, Profile, ValueRef,
};

use crate::{MdocEnvelopeError, MdocInvalidInputReason, MdocValidationProfile};

pub(super) fn project_mso_fields(
    bytes: &[u8],
    profile: MdocValidationProfile,
) -> Result<EncodedCbor, MdocEnvelopeError> {
    let malformed =
        || MdocEnvelopeError::InvalidInput(MdocInvalidInputReason::MalformedMobileSecurityObject);
    super::scan_received_limits(bytes)?;
    let source = validate_exact(bytes, Profile::received(), Limits::default()).map_err(
        |error| match error.reason() {
            reallyme_codec::cbor::general::ErrorReason::DuplicateMapKey => {
                MdocEnvelopeError::InvalidInput(MdocInvalidInputReason::DuplicateCborMapKey)
            }
            _ => malformed(),
        },
    )?;
    if source.frame().header().major_type() != MajorType::Map {
        return Err(malformed());
    }
    let mut children = source.children().map_err(|_| malformed())?;
    let mut fields = Vec::new();
    while let Some(key) = children.next() {
        let key = key.map_err(|_| malformed())?;
        let value = children
            .next()
            .ok_or_else(malformed)?
            .map_err(|_| malformed())?;
        let text = crate::received_cbor::text(key.frame())?;
        let known = super::MOBILE_SECURITY_OBJECT_KEYS.contains(&text.as_str())
            || text.as_str() == super::MOBILE_SECURITY_OBJECT_STATUS_KEY;
        if known {
            fields.push((key, value));
        } else if profile == MdocValidationProfile::Iso18013_5_2021 {
            return Err(malformed());
        }
    }
    let entries: Vec<_> = fields
        .iter()
        .map(|(key, value)| {
            MapEntry::new(
                ValueRef::Received(key.frame()),
                ValueRef::Received(value.frame()),
            )
        })
        .collect();
    let encoded = encode(
        &ValueRef::Map(&entries),
        Profile::received(),
        Limits::default(),
    )
    .map_err(|_| malformed())?;
    Ok(encoded)
}
