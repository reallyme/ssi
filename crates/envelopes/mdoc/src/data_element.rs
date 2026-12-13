// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded mdoc data-element projection for JSON-path query evaluation.

use core::fmt;

use ciborium::value::Value as CborValue;
use reallyme_ssi_proto::generated::legacy_json::{
    __buffa::oneof::legacy_json_value::Kind, LegacyJsonArray, LegacyJsonMember, LegacyJsonObject,
    LegacyJsonValue,
};
use serde_json::Value as JsonValue;
use std::collections::BTreeSet;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{MdocEnvelopeError, MdocInvalidInputReason};

/// A JSON-compatible mdoc data element whose identity data is wiped on drop.
#[non_exhaustive]
pub struct MdocDataElementJson(JsonValue);

impl MdocDataElementJson {
    /// Borrow the projected JSON value for DCQL evaluation.
    #[must_use]
    pub const fn as_value(&self) -> &JsonValue {
        &self.0
    }
}

impl fmt::Debug for MdocDataElementJson {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MdocDataElementJson([REDACTED])")
    }
}

impl Zeroize for MdocDataElementJson {
    fn zeroize(&mut self) {
        zeroize_json_value(&mut self.0);
    }
}

impl Drop for MdocDataElementJson {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for MdocDataElementJson {}

/// Decode one already-bounded mdoc element value into a JSON-compatible view.
///
/// CBOR tags are semantic wrappers for values such as full-date and tdate, so
/// the projection retains their wrapped value. Byte strings become base64url
/// text, avoiding the large per-byte allocation cost of JSON number arrays.
/// Maps with non-text keys are rejected because DCQL
/// claim paths cannot address them without an ambiguous lossy conversion.
pub fn decode_mdoc_data_element_json(
    element_value_cbor: &[u8],
) -> Result<MdocDataElementJson, MdocEnvelopeError> {
    let value = crate::cbor::cbor_bytes_to_value(element_value_cbor)?;
    let guarded = cbor_to_json(&value)?;
    Ok(MdocDataElementJson(guarded.to_json_value()))
}

fn cbor_to_json(value: &CborValue) -> Result<LegacyJsonValue, MdocEnvelopeError> {
    let kind = match value {
        CborValue::Null => Kind::NullValue(true),
        CborValue::Bool(value) => Kind::BooleanValue(*value),
        CborValue::Integer(value) => {
            let value = i128::from(*value);
            if let Ok(signed) = i64::try_from(value) {
                Kind::SignedValue(signed)
            } else {
                Kind::UnsignedValue(u64::try_from(value).map_err(|_| projection_error())?)
            }
        }
        CborValue::Float(value) if value.is_finite() => Kind::RealValue(*value),
        CborValue::Text(value) => Kind::StringValue(value.clone().into()),
        CborValue::Bytes(value) => {
            Kind::StringValue(reallyme_codec::base64url::bytes_to_base64url(value).into())
        }
        CborValue::Array(values) => {
            let mut array = LegacyJsonArray::default();
            for value in values {
                array.values.push(cbor_to_json(value)?);
            }
            Kind::ArrayValue(Box::new(array))
        }
        CborValue::Map(entries) => {
            let mut object = LegacyJsonObject::default();
            let mut names = BTreeSet::new();
            for (key, value) in entries {
                let CborValue::Text(key) = key else {
                    return Err(projection_error());
                };
                if !names.insert(key.as_str()) {
                    return Err(projection_error());
                }
                object.members.push(
                    LegacyJsonMember::default()
                        .with_name(key.clone())
                        .with_value(cbor_to_json(value)?),
                );
            }
            Kind::ObjectValue(Box::new(object))
        }
        CborValue::Tag(_, value) => return cbor_to_json(value),
        _ => return Err(projection_error()),
    };
    // Every accumulated child is a generated wiping owner. A later unsupported
    // map key or value cannot release earlier identifying content unprotected.
    Ok(LegacyJsonValue::default().with_kind(kind))
}

fn zeroize_json_value(value: &mut JsonValue) {
    match value {
        JsonValue::String(value) => value.zeroize(),
        JsonValue::Array(values) => {
            for value in values {
                zeroize_json_value(value);
            }
        }
        JsonValue::Object(object) => {
            for (mut key, mut value) in core::mem::take(object) {
                key.zeroize();
                zeroize_json_value(&mut value);
            }
        }
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Number(_) => {
            *value = JsonValue::Null;
        }
    }
}

const fn projection_error() -> MdocEnvelopeError {
    MdocEnvelopeError::InvalidInput(MdocInvalidInputReason::MalformedIssuerSignedItem)
}

#[cfg(test)]
#[path = "data_element_tests.rs"]
mod tests;
