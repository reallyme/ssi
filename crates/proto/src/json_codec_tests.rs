// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{project, Budget, CodecJsonValue, Reason, Source};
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

#[test]
fn caller_node_limit_cannot_raise_the_codec_ceiling() {
    let mut budget = Budget::new(usize::MAX);
    assert_eq!(budget.nodes, super::MAX_NODES);
    budget.nodes = 1;
    assert!(budget.charge_node().is_ok());
    assert!(matches!(
        budget.charge_node(),
        Err(Reason::CODEC_ERROR_REASON_CANONICAL_JSON_NODE_LIMIT)
    ));
    assert_eq!(budget.nodes, 0);
}

#[test]
fn array_entry_limit_is_independent_of_nodes() -> Result<(), Reason> {
    use super::{JsonArray, JsonValue, Kind};

    let null = JsonValue::default().with_kind(Kind::NullValue(true));
    let mut values = Vec::new();
    let entries = super::MAX_ENTRIES;
    values
        .try_reserve_exact(entries)
        .map_err(|_| super::ALLOCATION)?;
    values.resize(entries, null.clone());
    let array = JsonArray::default().with_values(values);
    let mut value = JsonValue::default().with_kind(Kind::ArrayValue(Box::new(array)));
    assert!(value.is_well_formed(1, usize::MAX));
    if let Some(Kind::ArrayValue(array)) = &mut value.kind {
        array
            .values
            .try_reserve_exact(1)
            .map_err(|_| super::ALLOCATION)?;
        array.values.push(null);
    }
    assert!(!value.is_well_formed(1, usize::MAX));
    Ok(())
}

#[test]
fn keys_and_nested_strings_share_one_utf8_budget() -> Result<(), Reason> {
    use super::{JsonArray, JsonMember, JsonObject, JsonValue, Kind};

    let remaining = super::MAX_TEXT_BYTES
        .checked_sub("é".len())
        .ok_or(Reason::CODEC_ERROR_REASON_CANONICAL_JSON_TOTAL_STRING_LIMIT)?;
    let within_limit = |key: &str| {
        let array = JsonArray::default().with_values(vec![JsonValue::from("x".repeat(remaining))]);
        let member = JsonMember::default()
            .with_name(key)
            .with_value(JsonValue::default().with_kind(Kind::ArrayValue(Box::new(array))));
        let object = JsonObject::default().with_members(vec![member]);
        JsonValue::default()
            .with_kind(Kind::ObjectValue(Box::new(object)))
            .is_well_formed(2, 3)
    };
    assert!(within_limit("é"));
    assert!(!within_limit("éx"));
    Ok(())
}
