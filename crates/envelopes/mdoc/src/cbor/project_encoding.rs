// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Project the legacy CBOR tree into the shared generated encoding contract.

use ciborium::value::Value;
use reallyme_codec::cbor::general::{encode_value, Profile};
use reallyme_codec_proto::generated::proto::reallyme::codec::v1::{
    codec_general_cbor_value::Value as Kind, CodecBoolResult, CodecBytesResult,
    CodecGeneralCborArray, CodecGeneralCborFloat, CodecGeneralCborFloatWidth, CodecGeneralCborMap,
    CodecGeneralCborMapEntry, CodecGeneralCborNegative, CodecGeneralCborTag,
    CodecGeneralCborUnsigned, CodecGeneralCborValue, CodecTextResult,
};
use zeroize::Zeroizing;

use super::encode_bounded::codec_error;
use crate::MdocEnvelopeError;

const BINARY64_QUIET_NAN_BIT: u64 = 1_u64 << 51;

// Resource counters are not wire values. They bound the generated owner graph
// before copying any identifying text or bytes into it.
struct Budget {
    nodes: usize,
    content: usize,
    maximum: usize,
    limit_error: MdocEnvelopeError,
}

pub(super) fn project(
    value: &Value,
    maximum: usize,
    limit_error: MdocEnvelopeError,
) -> Result<CodecGeneralCborValue, MdocEnvelopeError> {
    let mut budget = Budget {
        nodes: 0,
        content: 0,
        maximum,
        limit_error,
    };
    project_value(value, 0, &mut budget)
}

fn project_value(
    value: &Value,
    depth: usize,
    budget: &mut Budget,
) -> Result<CodecGeneralCborValue, MdocEnvelopeError> {
    budget.nodes = budget.nodes.checked_add(1).ok_or(MdocEnvelopeError::Cbor)?;
    if depth > crate::model::MAX_MDOC_CBOR_DEPTH || budget.nodes > crate::model::MAX_MDOC_CBOR_ITEMS
    {
        return Err(MdocEnvelopeError::Cbor);
    }
    let next = depth.checked_add(1).ok_or(MdocEnvelopeError::Cbor)?;
    let kind = match value {
        Value::Integer(value) => {
            let integer = Zeroizing::new(i128::from(*value));
            if *integer >= 0 {
                Kind::UnsignedValue(Box::new(CodecGeneralCborUnsigned::default().with_argument(
                    u64::try_from(*integer).map_err(|_| MdocEnvelopeError::Cbor)?,
                )))
            } else {
                let argument = Zeroizing::new(
                    (-1_i128)
                        .checked_sub(*integer)
                        .ok_or(MdocEnvelopeError::Cbor)?,
                );
                Kind::NegativeValue(Box::new(CodecGeneralCborNegative::default().with_argument(
                    u64::try_from(*argument).map_err(|_| MdocEnvelopeError::Cbor)?,
                )))
            }
        }
        Value::Bytes(bytes) => {
            charge(bytes.len(), budget)?;
            Kind::BytesValue(Box::new(
                CodecBytesResult::default().with_value(bytes.to_vec()),
            ))
        }
        Value::Text(text) => {
            charge(text.len(), budget)?;
            Kind::TextValue(Box::new(
                CodecTextResult::default().with_value(text.as_str()),
            ))
        }
        Value::Array(values) => {
            let mut projected = CodecGeneralCborArray::default();
            for value in values {
                projected.values.push(project_value(value, next, budget)?);
            }
            Kind::ArrayValue(Box::new(projected))
        }
        Value::Map(entries) => {
            let mut projected = CodecGeneralCborMap::default();
            for (key, value) in entries {
                // The entry owns its key before projecting the value, so a late
                // failure also clears every earlier field and map member.
                let entry = CodecGeneralCborMapEntry::default()
                    .with_key(project_value(key, next, budget)?)
                    .with_value(project_value(value, next, budget)?);
                projected.entries.push(entry);
            }
            Kind::MapValue(Box::new(projected))
        }
        Value::Tag(tag, value) => Kind::TagValue(Box::new(
            CodecGeneralCborTag::default()
                .with_tag(*tag)
                .with_value(project_value(value, next, budget)?),
        )),
        Value::Float(value) => return project_float(*value),
        Value::Bool(value) => {
            Kind::BoolValue(Box::new(CodecBoolResult::default().with_value(*value)))
        }
        Value::Null => Kind::NullValue(Box::default()),
        _ => return Err(MdocEnvelopeError::Cbor),
    };
    Ok(CodecGeneralCborValue::default().with_value(kind))
}

fn charge(length: usize, budget: &mut Budget) -> Result<(), MdocEnvelopeError> {
    budget.content = budget
        .content
        .checked_add(length)
        .ok_or(budget.limit_error)?;
    if budget.content > budget.maximum {
        return Err(budget.limit_error);
    }
    Ok(())
}

fn project_float(value: f64) -> Result<CodecGeneralCborValue, MdocEnvelopeError> {
    let value = CodecGeneralCborFloat::default()
        .with_width(CodecGeneralCborFloatWidth::Binary64)
        .with_bits(value.to_bits());
    // Legacy float conversion quieted signaling NaNs before testing narrower
    // round trips, leaving these values binary64. Preserve that representation;
    // shared Codec chooses the exact shortest encoding for every other value.
    let profile = if value.bits & BINARY64_QUIET_NAN_BIT == 0
        && reallyme_codec::cbor::general::float_properties(&value)
            .map_err(|error| codec_error(error, MdocEnvelopeError::Cbor))?
            .nan
    {
        Profile::received()
    } else {
        Profile::preferred()
    };
    let value = CodecGeneralCborValue::default().with_value(Kind::FloatValue(Box::new(value)));
    let encoded = encode_value(&value, profile, Default::default())
        .map_err(|error| codec_error(error, MdocEnvelopeError::Cbor))?;
    Ok(
        CodecGeneralCborValue::default().with_value(Kind::ReceivedValue(Box::new(
            CodecBytesResult::default().with_value(encoded.as_bytes().to_vec()),
        ))),
    )
}
