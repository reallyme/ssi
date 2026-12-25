// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{jcs_utf8_bytes, JsonValue};
use crate::committed::error::VcError;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;

#[test]
fn claim_values_use_rfc8785_number_and_utf16_key_ordering() -> serde_json::Result<()> {
    let value = serde_json::json!({
        "\u{1f600}": 333_333_333.333_333_3,
        "\u{fffd}": true
    });

    let canonical = jcs_utf8_bytes(&serde_json::from_value::<JsonValue>(value.clone())?);
    assert!(canonical.is_ok());
    if let Ok(canonical) = canonical {
        assert_eq!(
            canonical,
            "{\"😀\":333333333.3333333,\"�\":true}".as_bytes()
        );
    }
    Ok(())
}

#[test]
fn claim_integer_outside_jcs_safe_range_has_a_typed_failure() -> serde_json::Result<()> {
    let value = serde_json::json!(9_007_199_254_740_992_u64);

    assert_eq!(
        (jcs_utf8_bytes(&serde_json::from_value::<JsonValue>(value.clone())?))
            .err()
            .map(IdentityReason::from),
        Some(IdentityReason::from(VcError::ClaimValueNotCanonical))
    );
    Ok(())
}

#[test]
fn invalid_protobuf_claims_cannot_commit_as_null_or_discard_duplicate_members() {
    use reallyme_ssi_proto::generated::json::{
        __buffa::oneof::json_value::Kind, JsonMember, JsonObject,
    };
    let null = || JsonValue::default().with_kind(Kind::NullValue(true));
    let member = || {
        JsonMember::default()
            .with_name("x")
            .with_value(null())
    };
    let object = |members: Vec<JsonMember>| {
        let mut record = JsonObject::default();
        record.members = members.into();
        JsonValue::default().with_kind(Kind::ObjectValue(Box::new(record)))
    };
    for value in [
        JsonValue::default(),
        JsonValue::default().with_kind(Kind::NullValue(false)),
        JsonValue::default().with_kind(Kind::RealValue(f64::NAN)),
        JsonValue::default().with_kind(Kind::RealValue(f64::INFINITY)),
        object(vec![JsonMember::default().with_name("x")]),
        object(vec![member(), member()]),
    ] {
        assert!(matches!(
            jcs_utf8_bytes(&value),
            Err(VcError::ClaimValueNotCanonical)
        ));
    }
    assert_eq!(
        jcs_utf8_bytes(&null()).ok().as_deref(),
        Some(b"null".as_slice())
    );
}

#[test]
fn claim_depth_is_bounded_before_serialization() {
    use reallyme_ssi_proto::generated::json::{
        __buffa::oneof::json_value::Kind, JsonArray,
    };
    let mut claim = JsonValue::default().with_kind(Kind::BooleanValue(true));
    for _ in 0..65 {
        let mut array = JsonArray::default();
        array.values.push(claim);
        claim = JsonValue::default().with_kind(Kind::ArrayValue(Box::new(array)));
    }
    assert!(matches!(
        jcs_utf8_bytes(&claim),
        Err(VcError::ClaimValueNotCanonical)
    ));
}
