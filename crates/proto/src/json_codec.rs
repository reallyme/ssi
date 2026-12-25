// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Project Codec's validated JSON tree without reparsing the document or
//! exposing partially constructed objects to a non-wiping deserializer.

use reallyme_codec_proto::generated::proto::reallyme::codec::v1::{
    codec_json_value::Kind as Source, CodecErrorReason as Reason, CodecJsonDecodeResult,
    CodecJsonValue,
};

use crate::generated::json::{
    __buffa::oneof::json_value::Kind, JsonArray, JsonMember, JsonObject, JsonValue,
};

const INVALID: Reason = Reason::CODEC_ERROR_REASON_CANONICAL_INVALID_JSON;
const ALLOCATION: Reason = Reason::CODEC_ERROR_REASON_CANONICAL_JSON_ALLOCATION_FAILURE;
// Mirror Codec's hard ceiling even if a caller constructs a result manually.
const MAX_DEPTH: u8 = 64;
const MAX_ENTRIES: usize = 65_536;
const MAX_NODES: usize = 1_048_576;
const MAX_TEXT_BYTES: usize = 16 * 1_048_576;

// A decoded message may also arrive directly over protobuf. Apply Codec's
// hard ceilings before reserving storage, even when no parser ran locally.
struct Budget {
    nodes: usize,
    text: usize,
}

impl Budget {
    fn container(&self, entries: usize) -> Result<(), Reason> {
        if entries > MAX_ENTRIES {
            return Err(Reason::CODEC_ERROR_REASON_CANONICAL_JSON_ENTRY_LIMIT);
        }
        if entries > self.nodes {
            return Err(Reason::CODEC_ERROR_REASON_CANONICAL_JSON_NODE_LIMIT);
        }
        Ok(())
    }

    fn charge_text(&mut self, text: &str) -> Result<(), Reason> {
        self.text = self
            .text
            .checked_sub(text.len())
            .ok_or(Reason::CODEC_ERROR_REASON_CANONICAL_JSON_TOTAL_STRING_LIMIT)?;
        Ok(())
    }
}

impl TryFrom<&CodecJsonDecodeResult> for JsonValue {
    type Error = Reason;

    fn try_from(decoded: &CodecJsonDecodeResult) -> Result<Self, Reason> {
        let mut budget = Budget {
            nodes: MAX_NODES,
            text: MAX_TEXT_BYTES,
        };
        project(
            decoded.value.as_option().ok_or(INVALID)?,
            MAX_DEPTH,
            &mut budget,
        )
    }
}

fn project(
    value: &CodecJsonValue,
    remaining: u8,
    budget: &mut Budget,
) -> Result<JsonValue, Reason> {
    budget.nodes = budget
        .nodes
        .checked_sub(1)
        .ok_or(Reason::CODEC_ERROR_REASON_CANONICAL_JSON_NODE_LIMIT)?;
    let descend = || {
        remaining
            .checked_sub(1)
            .ok_or(Reason::CODEC_ERROR_REASON_CANONICAL_JSON_DEPTH_LIMIT)
    };
    let kind = match value.kind.as_ref().ok_or(INVALID)? {
        Source::NullValue(_) => Kind::NullValue(true),
        Source::BoolValue(value) => Kind::BooleanValue(*value),
        Source::StringValue(value) => {
            budget.charge_text(value.as_str())?;
            Kind::StringValue(value.as_str().to_owned().into())
        }
        Source::NumberText(text) => {
            budget.charge_text(text.as_str())?;
            number(text.as_str())?
        }
        Source::ArrayValue(array) => {
            let depth = descend()?;
            budget.container(array.values.len())?;
            let mut output = JsonArray::default();
            output
                .values
                .try_reserve_exact(array.values.len())
                .map_err(|_| ALLOCATION)?;
            for child in &array.values {
                output.values.push(project(child, depth, budget)?);
            }
            Kind::ArrayValue(Box::new(output))
        }
        Source::ObjectValue(object) => {
            let depth = descend()?;
            budget.container(object.members.len())?;
            let mut names = std::collections::BTreeSet::new();
            let mut output = JsonObject::default();
            output
                .members
                .try_reserve_exact(object.members.len())
                .map_err(|_| ALLOCATION)?;
            for member in &object.members {
                let name = member.name.as_str();
                budget.charge_text(name)?;
                if !names.insert(name) {
                    return Err(Reason::CODEC_ERROR_REASON_CANONICAL_JSON_DUPLICATE_PROPERTY);
                }
                let child = project(member.value.as_option().ok_or(INVALID)?, depth, budget)?;
                output.members.push(
                    JsonMember::default()
                        .with_name(name.to_owned())
                        .with_value(child),
                );
            }
            Kind::ObjectValue(Box::new(output))
        }
    };
    Ok(JsonValue::default().with_kind(kind))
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
        .decode_json_from_slice::<JsonValue>(text.as_bytes())
        .map_err(|_| INVALID)?;
    match scalar.kind.take() {
        Some(integer @ (Kind::UnsignedValue(_) | Kind::SignedValue(_))) => return Ok(integer),
        Some(Kind::RealValue(_)) => {}
        _ => return Err(INVALID),
    }
    // Some JSON decoders fall back to binary64 on integer overflow. Avoid
    // admitting distinct integer identifiers as the same rounded value.
    if text != "-0" && !text.contains(['.', 'e', 'E']) {
        return Err(Reason::CODEC_ERROR_REASON_CANONICAL_JSON_NUMBER_OUT_OF_RANGE);
    }
    // Use the original decimal spelling for correct binary64 rounding.
    let value = text.parse::<f64>().map_err(|_| INVALID)?;
    if !value.is_finite() {
        return Err(INVALID);
    }
    Ok(Kind::RealValue(value))
}

#[cfg(test)]
mod tests {
    use super::*;
    use reallyme_codec_proto::generated::proto::reallyme::codec::v1::{
        CodecJsonArray, CodecJsonMember, CodecJsonObject,
    };

    // Exercise the hard limits with small budgets. Keys, string contents and
    // numeric tokens share one allowance across nested containers.
    fn document() -> CodecJsonValue {
        let values = CodecJsonArray::default().with_values(vec![
            CodecJsonValue::default().with_kind(Source::StringValue("é".into())),
            CodecJsonValue::default().with_kind(Source::NumberText("12".into())),
        ]);
        let member = CodecJsonMember::default()
            .with_name("id")
            .with_value(CodecJsonValue::default().with_kind(Source::ArrayValue(Box::new(values))));
        let object = CodecJsonObject::default().with_members(vec![member]);
        CodecJsonValue::default().with_kind(Source::ObjectValue(Box::new(object)))
    }

    #[test]
    fn exact_node_and_utf8_byte_limits_are_inclusive() {
        let mut budget = Budget { nodes: 4, text: 6 };
        assert!(project(&document(), 2, &mut budget).is_ok());
        assert_eq!((budget.nodes, budget.text), (0, 0));
    }

    #[test]
    fn nested_values_cannot_reset_or_overdraw_the_budget() {
        let mut nodes = Budget { nodes: 3, text: 6 };
        assert!(matches!(
            project(&document(), 2, &mut nodes),
            Err(Reason::CODEC_ERROR_REASON_CANONICAL_JSON_NODE_LIMIT)
        ));
        let mut text = Budget { nodes: 4, text: 5 };
        assert!(matches!(
            project(&document(), 2, &mut text),
            Err(Reason::CODEC_ERROR_REASON_CANONICAL_JSON_TOTAL_STRING_LIMIT)
        ));
    }
}
