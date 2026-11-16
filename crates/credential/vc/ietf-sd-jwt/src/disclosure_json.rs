// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! RFC 9901 array framing over the generated guarded JSON graph.

use reallyme_ssi_proto::generated::legacy_json::{
    __buffa::oneof::legacy_json_value::Kind, LegacyJsonArray, LegacyJsonValue,
};
use zeroize::Zeroizing;

use crate::IetfSdJwtVcError;

pub(crate) fn array(salt: &str, name: Option<&str>, value: LegacyJsonValue) -> LegacyJsonValue {
    let mut array = LegacyJsonArray::default();
    array.values.push(text(salt));
    if let Some(name) = name {
        array.values.push(text(name));
    }
    array.values.push(value);
    LegacyJsonValue::default().with_kind(Kind::ArrayValue(Box::new(array)))
}

fn text(value: &str) -> LegacyJsonValue {
    LegacyJsonValue::default().with_kind(Kind::StringValue(value.to_owned().into()))
}

pub(crate) fn encode_value(
    value: &serde_json::Value,
) -> Result<Zeroizing<Vec<u8>>, IetfSdJwtVcError> {
    identity_core_primitives::encode_json::encode_guarded_json(&LegacyJsonValue::from_json_value(
        value,
    ))
    .map_err(|_| IetfSdJwtVcError::Serialization)
}

pub(crate) fn encode(
    salt: &str,
    name: Option<&str>,
    value: LegacyJsonValue,
) -> Result<Zeroizing<Vec<u8>>, IetfSdJwtVcError> {
    identity_core_primitives::encode_json::encode_guarded_json(&array(salt, name, value))
        .map_err(|_| IetfSdJwtVcError::Serialization)
}
