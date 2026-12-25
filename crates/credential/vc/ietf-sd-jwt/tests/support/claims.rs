// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::legacy_json::{
    LegacyJsonMember, LegacyJsonObject, LegacyJsonValue,
};

pub(super) fn claims_from_map(
    map: &serde_json::Map<String, serde_json::Value>,
) -> LegacyJsonObject {
    let mut object = LegacyJsonObject::default();
    object.members = map
        .iter()
        .map(|(key, value)| {
            LegacyJsonMember::default()
                .with_name(key.as_str())
                .with_value(LegacyJsonValue::from_json_value(value))
        })
        .collect();
    object
}
