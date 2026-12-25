// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::json::{JsonMember, JsonObject, JsonValue};

pub(super) fn claims_from_map(map: &serde_json::Map<String, serde_json::Value>) -> JsonObject {
    let mut object = JsonObject::default();
    object.members = map
        .iter()
        .map(|(key, value)| {
            JsonMember::default().with_name(key.as_str()).with_value(
                serde_json::from_value::<JsonValue>(value.clone()).expect("valid JSON fixture"),
            )
        })
        .collect();
    object
}
