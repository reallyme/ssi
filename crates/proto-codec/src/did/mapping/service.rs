// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::MessageField;
use buffa_types::sensitive::{__buffa::oneof::value::Kind, ListValue, Value};
use reallyme_did_types::Service as JsonService;
use reallyme_ssi_proto::generated::proto::meid::did::v1::Service as PbService;
use zeroize::Zeroizing;

use crate::did::DidProtoCodecError;

/// Largest integer magnitude that `google.protobuf.Value.number_value` (an
/// IEEE 754 double) represents exactly: 2^53 - 1.
const MAX_EXACT_INTEGER: u64 = 9_007_199_254_740_991;

/// [`MAX_EXACT_INTEGER`] as a double; the value is exactly representable.
const MAX_EXACT_INTEGER_F64: f64 = 9_007_199_254_740_991.0;

/// JSON-domain service to did:me protobuf.
pub fn service_to_proto(s: &JsonService) -> Result<PbService, DidProtoCodecError> {
    let mut service = Zeroizing::new(PbService::default());
    service.service_endpoint = MessageField::some(Value::default());
    let endpoint = service
        .service_endpoint
        .as_option_mut()
        .ok_or(DidProtoCodecError::InvalidServiceEndpoint)?;
    json_value_to_proto(&s.service_endpoint, endpoint)?;
    service.id = s.id.clone().into();
    service.r#type = s.service_type.clone().into();
    Ok(core::mem::take(&mut *service))
}

/// did:me protobuf service to JSON-domain model.
pub fn service_from_proto(p: &PbService) -> Result<JsonService, DidProtoCodecError> {
    let mut service = Zeroizing::new(JsonService {
        id: String::new(),
        service_type: String::new(),
        service_endpoint: serde_json::Value::Null,
    });
    if let Some(endpoint) = p.service_endpoint.as_option() {
        proto_value_to_json(endpoint, &mut service.service_endpoint)?;
    }
    Ok(JsonService {
        id: p.id.as_ref().to_owned(),
        service_type: p.r#type.as_ref().to_owned(),
        service_endpoint: core::mem::take(&mut service.service_endpoint),
    })
}

// Populate nested values directly inside the service's cleanup owner. A later
// unsupported number can fail without releasing any earlier strings or keys.
fn json_value_to_proto(
    value: &serde_json::Value,
    output: &mut Value,
) -> Result<(), DidProtoCodecError> {
    output.kind = Some(match value {
        serde_json::Value::Null => Kind::NullValue(Default::default()),
        serde_json::Value::Bool(value) => Kind::BoolValue(*value),
        serde_json::Value::Number(value) => Kind::NumberValue(json_number_to_f64(value)?),
        serde_json::Value::String(value) => Kind::StringValue(value.clone().into()),
        serde_json::Value::Array(items) => {
            let kind = output.kind.insert(Kind::ListValue(Box::new(ListValue {
                values: Vec::with_capacity(items.len()).into(),
            })));
            let Kind::ListValue(list) = kind else {
                return Err(DidProtoCodecError::InvalidServiceEndpoint);
            };
            for item in items {
                let index = list.values.len();
                list.values.push(Value::default());
                let child = list
                    .values
                    .get_mut(index)
                    .ok_or(DidProtoCodecError::InvalidServiceEndpoint)?;
                json_value_to_proto(item, child)?;
            }
            return Ok(());
        }
        serde_json::Value::Object(map) => {
            let kind = output.kind.insert(Kind::StructValue(Box::default()));
            let Kind::StructValue(object) = kind else {
                return Err(DidProtoCodecError::InvalidServiceEndpoint);
            };
            for (key, item) in map {
                let key: buffa_types::sensitive::SecretString = key.clone().into();
                object.fields.insert(key.clone(), Value::default());
                let child = object
                    .fields
                    .get_mut(&key)
                    .ok_or(DidProtoCodecError::InvalidServiceEndpoint)?;
                json_value_to_proto(item, child)?;
            }
            return Ok(());
        }
    });
    Ok(())
}

fn proto_value_to_json(
    value: &Value,
    output: &mut serde_json::Value,
) -> Result<(), DidProtoCodecError> {
    *output = match value.kind.as_ref() {
        Some(Kind::NullValue(_)) | None => serde_json::Value::Null,
        Some(Kind::BoolValue(value)) => serde_json::Value::Bool(*value),
        Some(Kind::NumberValue(value)) => serde_json::Value::Number(f64_to_json_number(*value)?),
        Some(Kind::StringValue(value)) => serde_json::Value::String(value.as_ref().to_owned()),
        Some(Kind::ListValue(list)) => {
            *output = serde_json::Value::Array(Vec::with_capacity(list.values.len()));
            let array = output
                .as_array_mut()
                .ok_or(DidProtoCodecError::InvalidServiceEndpoint)?;
            for value in &list.values {
                array.push(serde_json::Value::Null);
                let child = array
                    .last_mut()
                    .ok_or(DidProtoCodecError::InvalidServiceEndpoint)?;
                proto_value_to_json(value, child)?;
            }
            return Ok(());
        }
        Some(Kind::StructValue(object)) => {
            *output = serde_json::Value::Object(serde_json::Map::new());
            let map = output
                .as_object_mut()
                .ok_or(DidProtoCodecError::InvalidServiceEndpoint)?;
            for (key, item) in &object.fields {
                let child = map
                    .entry(key.as_ref().to_owned())
                    .or_insert(serde_json::Value::Null);
                proto_value_to_json(item, child)?;
            }
            return Ok(());
        }
    };
    Ok(())
}

/// Convert a JSON number into a protobuf double without silent precision loss.
///
/// Integers outside the exactly representable double range are rejected
/// instead of being rounded.
fn json_number_to_f64(value: &serde_json::Number) -> Result<f64, DidProtoCodecError> {
    let integer_exact = if let Some(integer) = value.as_i64() {
        integer.unsigned_abs() <= MAX_EXACT_INTEGER
    } else if let Some(integer) = value.as_u64() {
        integer <= MAX_EXACT_INTEGER
    } else {
        true
    };
    if !integer_exact {
        return Err(DidProtoCodecError::InvalidServiceEndpoint);
    }
    value
        .as_f64()
        .filter(|number| number.is_finite())
        .ok_or(DidProtoCodecError::InvalidServiceEndpoint)
}

/// Convert a protobuf double into a JSON number, restoring integer form for
/// integral values in the exactly representable range.
fn f64_to_json_number(value: f64) -> Result<serde_json::Number, DidProtoCodecError> {
    let integral = value.is_finite()
        && value.fract() == 0.0
        && value.abs() <= MAX_EXACT_INTEGER_F64
        && !(value == 0.0 && value.is_sign_negative());
    if integral {
        // Exact: the value is integral and its magnitude is at most 2^53 - 1,
        // so the conversion neither truncates nor rounds.
        let integer = value as i64;
        return Ok(serde_json::Number::from(integer));
    }
    serde_json::Number::from_f64(value).ok_or(DidProtoCodecError::InvalidServiceEndpoint)
}
