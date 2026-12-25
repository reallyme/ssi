// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! RFC 9901 array framing over the generated guarded JSON graph.

use reallyme_ssi_proto::generated::json::{__buffa::oneof::json_value::Kind, JsonArray, JsonValue};
use reallyme_ssi_proto::GuardedBytes;

use crate::IetfSdJwtVcError;

pub(crate) fn array(salt: &str, name: Option<&str>, value: JsonValue) -> JsonValue {
    let mut array = JsonArray::default();
    array.values.push(text(salt));
    if let Some(name) = name {
        array.values.push(text(name));
    }
    array.values.push(value);
    JsonValue::default().with_kind(Kind::ArrayValue(Box::new(array)))
}

fn text(value: &str) -> JsonValue {
    JsonValue::default().with_kind(Kind::StringValue(value.to_owned().into()))
}

pub(crate) fn encode(
    salt: &str,
    name: Option<&str>,
    value: JsonValue,
) -> Result<GuardedBytes, IetfSdJwtVcError> {
    identity_core_primitives::encode_json::encode_guarded_json(&array(salt, name, value))
        .map_err(|_| IetfSdJwtVcError::Serialization)
}
