// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Project Codec's validated JSON tree without reparsing the document or
//! exposing partially constructed objects to a non-wiping deserializer.

use reallyme_codec_proto::generated::proto::reallyme::codec::v1::{
    codec_json_value::Kind as Source, CodecErrorReason as Reason, CodecJsonDecodeResult,
    CodecJsonValue,
};

use crate::generated::legacy_json::{
    __buffa::oneof::legacy_json_value::Kind, LegacyJsonArray, LegacyJsonMember, LegacyJsonObject,
    LegacyJsonValue,
};

const INVALID: Reason = Reason::CODEC_ERROR_REASON_CANONICAL_INVALID_JSON;
const ALLOCATION: Reason = Reason::CODEC_ERROR_REASON_CANONICAL_JSON_ALLOCATION_FAILURE;
// Mirror Codec's hard ceiling even if a caller constructs a result manually.
const MAX_DEPTH: u8 = 64;

impl TryFrom<&CodecJsonDecodeResult> for LegacyJsonValue {
    type Error = Reason;

    fn try_from(decoded: &CodecJsonDecodeResult) -> Result<Self, Reason> {
        project(decoded.value.as_option().ok_or(INVALID)?, MAX_DEPTH)
    }
}

fn project(value: &CodecJsonValue, remaining: u8) -> Result<LegacyJsonValue, Reason> {
    let descend = || {
        remaining
            .checked_sub(1)
            .ok_or(Reason::CODEC_ERROR_REASON_CANONICAL_JSON_DEPTH_LIMIT)
    };
    let kind = match value.kind.as_ref().ok_or(INVALID)? {
        Source::NullValue(_) => Kind::NullValue(true),
        Source::BoolValue(value) => Kind::BooleanValue(*value),
        Source::StringValue(value) => Kind::StringValue(value.as_str().to_owned().into()),
        Source::NumberText(text) => number(text.as_str())?,
        Source::ArrayValue(array) => {
            let depth = descend()?;
            let mut output = LegacyJsonArray::default();
            output
                .values
                .try_reserve_exact(array.values.len())
                .map_err(|_| ALLOCATION)?;
            for child in &array.values {
                output.values.push(project(child, depth)?);
            }
            Kind::ArrayValue(Box::new(output))
        }
        Source::ObjectValue(object) => {
            let depth = descend()?;
            let mut names = std::collections::BTreeSet::new();
            let mut output = LegacyJsonObject::default();
            output
                .members
                .try_reserve_exact(object.members.len())
                .map_err(|_| ALLOCATION)?;
            for member in &object.members {
                let name = member.name.as_str();
                if !names.insert(name) {
                    return Err(Reason::CODEC_ERROR_REASON_CANONICAL_JSON_DUPLICATE_PROPERTY);
                }
                let child = project(member.value.as_option().ok_or(INVALID)?, depth)?;
                output.members.push(
                    LegacyJsonMember::default()
                        .with_name(name.to_owned())
                        .with_value(child),
                );
            }
            Kind::ObjectValue(Box::new(output))
        }
    };
    Ok(LegacyJsonValue::default().with_kind(kind))
}

fn number(text: &str) -> Result<Kind, Reason> {
    // A protobuf caller can supply NumberText without going through Codec.
    // Require a single number token, including JSON's leading-zero rules.
    // Reject whitespace and containers before dispatching the scalar decoder.
    if !matches!(text.as_bytes().first(), Some(b'-' | b'0'..=b'9'))
        || !text.as_bytes().last().is_some_and(u8::is_ascii_digit)
    {
        return Err(INVALID);
    }
    let mut scalar = buffa::DecodeOptions::new()
        .with_recursion_limit(1)
        .decode_json_from_slice::<LegacyJsonValue>(text.as_bytes())
        .map_err(|_| INVALID)?;
    match scalar.kind.take() {
        Some(integer @ (Kind::UnsignedValue(_) | Kind::SignedValue(_))) => return Ok(integer),
        Some(Kind::RealValue(_)) => {}
        _ => return Err(INVALID),
    }
    // Use the original decimal spelling for correct binary64 rounding.
    let value = text.parse::<f64>().map_err(|_| INVALID)?;
    if !value.is_finite() {
        return Err(INVALID);
    }
    Ok(Kind::RealValue(value))
}
