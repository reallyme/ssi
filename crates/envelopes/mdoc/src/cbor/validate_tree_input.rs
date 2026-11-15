// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Validate before allocating a ciborium tree, including scalar compatibility.
//! Otherwise a late invalid string or unsupported simple value can make the
//! upstream deserializer discard partially allocated identifying fields.

use reallyme_codec::cbor::general::{validate_exact, Frame, Limits, MajorType, Profile};

use crate::{MdocEnvelopeError, MdocInvalidInputReason};

pub(super) fn validate_tree_input(bytes: &[u8]) -> Result<(), MdocEnvelopeError> {
    let item = validate_exact(bytes, Profile::received(), Limits::default()).map_err(|error| {
        if error.reason() == reallyme_codec::cbor::general::ErrorReason::DuplicateMapKey {
            MdocEnvelopeError::InvalidInput(MdocInvalidInputReason::DuplicateCborMapKey)
        } else {
            MdocEnvelopeError::Cbor
        }
    })?;
    compatible(item.frame())
}

fn compatible(frame: &Frame<'_>) -> Result<(), MdocEnvelopeError> {
    match frame.header().major_type() {
        MajorType::Array | MajorType::Map | MajorType::Tag => {
            for child in frame.children().map_err(|_| MdocEnvelopeError::Cbor)? {
                compatible(&child.map_err(|_| MdocEnvelopeError::Cbor)?)?;
            }
        }
        MajorType::Simple => {
            const FALSE: u8 = 20;
            const TRUE: u8 = 21;
            const NULL: u8 = 22;
            if !matches!(frame.simple_value(), Ok(FALSE | TRUE | NULL)) && frame.float().is_err() {
                return Err(MdocEnvelopeError::Cbor);
            }
        }
        _ => {}
    }
    Ok(())
}
