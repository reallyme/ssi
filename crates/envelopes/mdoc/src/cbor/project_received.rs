// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Adapt Codec's validated borrowed frames into the legacy CBOR value API.
//! Each partially projected container is wipe-owned before its first child.

use ciborium::value::Value;
use reallyme_codec::cbor::general::{Frame, MajorType};

use super::ZeroizingCborValue;
use crate::MdocEnvelopeError;

pub(super) fn project(frame: &Frame<'_>) -> Result<ZeroizingCborValue, MdocEnvelopeError> {
    let fail = || MdocEnvelopeError::Cbor;
    let value = match frame.header().major_type() {
        MajorType::Unsigned => {
            Value::Integer(frame.integer().map_err(|_| fail())?.argument().into())
        }
        MajorType::Negative => {
            let magnitude = i128::from(frame.integer().map_err(|_| fail())?.argument());
            let integer = (-1_i128).checked_sub(magnitude).ok_or_else(fail)?;
            Value::Integer(ciborium::value::Integer::try_from(integer).map_err(|_| fail())?)
        }
        MajorType::Text => {
            let mut text = crate::received_cbor::text(frame)?;
            Value::Text(core::mem::take(&mut *text))
        }
        MajorType::Bytes => {
            // The received span bounds all concatenated chunks. Reserving it
            // once avoids releasing plaintext through Vec's growth allocator.
            let mut bytes = zeroize::Zeroizing::new(Vec::new());
            bytes
                .try_reserve_exact(frame.received_bytes().len())
                .map_err(|_| fail())?;
            for chunk in frame.string_chunks().map_err(|_| fail())? {
                bytes.extend_from_slice(chunk.map_err(|_| fail())?);
            }
            Value::Bytes(core::mem::take(&mut *bytes))
        }
        MajorType::Array => {
            let mut owner = ZeroizingCborValue::new(Value::Array(Vec::new()));
            if let Value::Array(items) = &mut owner.value {
                for child in frame.children().map_err(|_| fail())? {
                    let mut child = project(&child.map_err(|_| fail())?)?;
                    items.push(core::mem::replace(&mut child.value, Value::Null));
                }
            }
            return Ok(owner);
        }
        MajorType::Map => {
            let mut owner = ZeroizingCborValue::new(Value::Map(Vec::new()));
            if let Value::Map(entries) = &mut owner.value {
                let mut children = frame.children().map_err(|_| fail())?;
                while let Some(key) = children.next() {
                    let mut key = project(&key.map_err(|_| fail())?)?;
                    let value = children.next().ok_or_else(fail)?.map_err(|_| fail())?;
                    let mut value = project(&value)?;
                    entries.push((
                        core::mem::replace(&mut key.value, Value::Null),
                        core::mem::replace(&mut value.value, Value::Null),
                    ));
                }
            }
            return Ok(owner);
        }
        MajorType::Tag => {
            let tag = frame.header().argument().ok_or_else(fail)?;
            let mut children = frame.children().map_err(|_| fail())?;
            let child = children.next().ok_or_else(fail)?.map_err(|_| fail())?;
            let mut child = project(&child)?;
            Value::Tag(
                tag,
                Box::new(core::mem::replace(&mut child.value, Value::Null)),
            )
        }
        MajorType::CODEC_GENERAL_CBOR_MAJOR_TYPE_UNSPECIFIED => return Err(fail()),
        MajorType::Simple => match frame.simple_value() {
            Ok(20) => Value::Bool(false),
            Ok(21) => Value::Bool(true),
            Ok(22) => Value::Null,
            _ => Value::Float(frame.float().map_err(|_| fail())?.to_f64()),
        },
    };
    Ok(ZeroizingCborValue::new(value))
}
