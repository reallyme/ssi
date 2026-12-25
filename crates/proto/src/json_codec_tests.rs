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
