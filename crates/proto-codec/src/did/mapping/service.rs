// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::MessageField;
use buffa_types::sensitive::{__buffa::oneof::value::Kind, ListValue, Value};
use reallyme_did_types::Service as JsonService;
use reallyme_ssi_proto::generated::legacy_json::{
    __buffa::oneof::legacy_json_value::Kind as JsonKind, LegacyJsonArray, LegacyJsonMember,
    LegacyJsonObject, LegacyJsonValue,
};
use reallyme_ssi_proto::generated::proto::meid::did::v1::Service as PbService;
use zeroize::Zeroizing;

// Standalone service conversions must enforce the DID parser's nesting bound
// even for callers constructing messages without the parser.
const MAX_ENDPOINT_DEPTH: u8 = 32;

use crate::did::DidProtoCodecError;

/// Largest integer magnitude that `google.protobuf.Value.number_value` (an
/// IEEE 754 double) represents exactly: 2^53 - 1.
const MAX_EXACT_INTEGER: u64 = 9_007_199_254_740_991;

/// [`MAX_EXACT_INTEGER`] as a double; the value is exactly representable.
const MAX_EXACT_INTEGER_F64: f64 = 9_007_199_254_740_991.0;

include!("generated/service_operations_api.rs");

fn service_to_proto_impl(s: &JsonService) -> Result<PbService, DidProtoCodecError> {
    if !s
        .service_endpoint
        .is_well_formed(MAX_ENDPOINT_DEPTH, 16_384)
    {
        return Err(DidProtoCodecError::InvalidServiceEndpoint);
    }
    let mut service = Zeroizing::new(PbService::default());
    service.service_endpoint = MessageField::some(Value::default());
    let endpoint = service
        .service_endpoint
        .as_option_mut()
        .ok_or(DidProtoCodecError::InvalidServiceEndpoint)?;
    json_value_to_proto(&s.service_endpoint, endpoint, MAX_ENDPOINT_DEPTH)?;
    service.id = s.id.clone().into();
    service.r#type = s.service_type.clone().into();
    Ok(core::mem::take(&mut *service))
}

fn service_from_proto_impl(p: &PbService) -> Result<JsonService, DidProtoCodecError> {
    let endpoint = p
        .service_endpoint
        .as_option()
        .map(|value| endpoint_projection(value, MAX_ENDPOINT_DEPTH))
        .transpose()?
        .unwrap_or_else(|| LegacyJsonValue::default().with_kind(JsonKind::NullValue(true)));
    Ok(JsonService {
        id: p.id.as_ref().to_owned(),
        service_type: p.r#type.as_ref().to_owned(),
        service_endpoint: endpoint,
    })
}

// Populate nested values directly inside the service's cleanup owner. A later
// unsupported number can fail without releasing any earlier strings or keys.
fn json_value_to_proto(
    value: &LegacyJsonValue,
    output: &mut Value,
    remaining: u8,
) -> Result<(), DidProtoCodecError> {
    let invalid = DidProtoCodecError::InvalidServiceEndpoint;
    output.kind = Some(match value.kind.as_ref().ok_or(invalid)? {
        JsonKind::NullValue(true) => Kind::NullValue(Default::default()),
        JsonKind::BooleanValue(value) => Kind::BoolValue(*value),
        // Guard the range before converting. Every integer in this interval
        // has an exact binary64 representation, including both endpoints.
        JsonKind::SignedValue(n) if n.unsigned_abs() <= MAX_EXACT_INTEGER => {
            Kind::NumberValue(*n as f64)
        }
        JsonKind::UnsignedValue(n) if *n <= MAX_EXACT_INTEGER => Kind::NumberValue(*n as f64),
        JsonKind::RealValue(n) if n.is_finite() => Kind::NumberValue(*n),
        JsonKind::StringValue(value) => Kind::StringValue(value.as_str().into()),
        JsonKind::ArrayValue(array) => {
            let items = &array.values;
            let child_depth = remaining
                .checked_sub(1)
                .ok_or(DidProtoCodecError::InvalidServiceEndpoint)?;
            let mut values = Vec::new();
            values
                .try_reserve_exact(items.len())
                .map_err(|_| DidProtoCodecError::InvalidServiceEndpoint)?;
            let kind = output.kind.insert(Kind::ListValue(Box::new(ListValue {
                values: values.into(),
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
                json_value_to_proto(item, child, child_depth)?;
            }
            return Ok(());
        }
        JsonKind::ObjectValue(map) => {
            let child_depth = remaining
                .checked_sub(1)
                .ok_or(DidProtoCodecError::InvalidServiceEndpoint)?;
            let kind = output.kind.insert(Kind::StructValue(Box::default()));
            let Kind::StructValue(object) = kind else {
                return Err(DidProtoCodecError::InvalidServiceEndpoint);
            };
            for member in &map.members {
                let item = member.value.as_option().ok_or(invalid)?;
                let key: buffa_types::sensitive::SecretString = member.name.as_str().into();
                object.fields.insert(key.clone(), Value::default());
                let child = object
                    .fields
                    .get_mut(&key)
                    .ok_or(DidProtoCodecError::InvalidServiceEndpoint)?;
                json_value_to_proto(item, child, child_depth)?;
            }
            return Ok(());
        }
        _ => return Err(invalid),
    });
    Ok(())
}

// Keep the entire partial projection guarded until all nested numeric values
// have passed validation. No ordinary JSON strings are allocated on rejection.
fn endpoint_projection(
    value: &Value,
    remaining: u8,
) -> Result<LegacyJsonValue, DidProtoCodecError> {
    let invalid = DidProtoCodecError::InvalidServiceEndpoint;
    let kind = match value.kind.as_ref() {
        Some(Kind::NullValue(_)) | None => JsonKind::NullValue(true),
        Some(Kind::BoolValue(value)) => JsonKind::BooleanValue(*value),
        Some(Kind::NumberValue(value)) => project_number(*value)?,
        Some(Kind::StringValue(value)) => JsonKind::StringValue(value.as_ref().into()),
        Some(Kind::ListValue(list)) => {
            let child_depth = remaining.checked_sub(1).ok_or(invalid)?;
            let mut values = Vec::new();
            values
                .try_reserve_exact(list.values.len())
                .map_err(|_| invalid)?;
            for value in &list.values {
                values.push(endpoint_projection(value, child_depth)?);
            }
            JsonKind::ArrayValue(Box::new(LegacyJsonArray::default().with_values(values)))
        }
        Some(Kind::StructValue(object)) => {
            let child_depth = remaining.checked_sub(1).ok_or(invalid)?;
            let mut members = Vec::new();
            members
                .try_reserve_exact(object.fields.len())
                .map_err(|_| invalid)?;
            for (key, item) in &object.fields {
                members.push(
                    LegacyJsonMember::default()
                        .with_name(key.as_ref())
                        .with_value(endpoint_projection(item, child_depth)?),
                );
            }
            members.sort_unstable_by(|a, b| a.name.as_str().cmp(b.name.as_str()));
            JsonKind::ObjectValue(Box::new(LegacyJsonObject::default().with_members(members)))
        }
    };
    Ok(LegacyJsonValue::default().with_kind(kind))
}

/// Convert a protobuf double into a JSON number, restoring integer form for
/// integral values in the exactly representable range.
fn project_number(value: f64) -> Result<JsonKind, DidProtoCodecError> {
    let integral = value.is_finite()
        && value.fract() == 0.0
        && value.abs() <= MAX_EXACT_INTEGER_F64
        && !(value == 0.0 && value.is_sign_negative());
    if integral {
        // Exact: the value is integral and its magnitude is at most 2^53 - 1,
        // so the conversion neither truncates nor rounds.
        let integer = value as i64;
        return Ok(match u64::try_from(integer) {
            Ok(positive) => JsonKind::UnsignedValue(positive),
            Err(_) => JsonKind::SignedValue(integer),
        });
    }
    if value.is_finite() {
        Ok(JsonKind::RealValue(value))
    } else {
        Err(DidProtoCodecError::InvalidServiceEndpoint)
    }
}
