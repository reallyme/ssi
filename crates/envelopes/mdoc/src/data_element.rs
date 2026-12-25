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
use std::collections::BTreeSet;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{MdocEnvelopeError, MdocInvalidInputReason};

include!("generated/data_element_models_api.rs");

include!("generated/data_element_methods_api.rs");

impl MdocDataElementJson {
    const fn as_value_impl(&self) -> &LegacyJsonValue {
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
        self.0.zeroize();
    }
}

impl Drop for MdocDataElementJson {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for MdocDataElementJson {}

include!("generated/data_element_operations_api.rs");

fn decode_mdoc_data_element_json_impl(
    element_value_cbor: &[u8],
) -> Result<MdocDataElementJson, MdocEnvelopeError> {
    let value = crate::cbor::cbor_bytes_to_value(element_value_cbor)?;
    cbor_to_json(&value).map(MdocDataElementJson)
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

const fn projection_error() -> MdocEnvelopeError {
    MdocEnvelopeError::InvalidInput(MdocInvalidInputReason::MalformedIssuerSignedItem)
}

#[cfg(test)]
#[path = "data_element_tests.rs"]
mod tests;
