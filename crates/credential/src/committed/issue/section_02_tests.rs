// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{jcs_utf8_bytes, LegacyJsonValue};
use crate::committed::error::VcError;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;

#[test]
fn claim_values_use_rfc8785_number_and_utf16_key_ordering() {
    let value = serde_json::json!({
        "\u{1f600}": 333_333_333.333_333_3,
        "\u{fffd}": true
    });

    let canonical = jcs_utf8_bytes(&LegacyJsonValue::from_json_value(&value));
    assert!(canonical.is_ok());
    if let Ok(canonical) = canonical {
        assert_eq!(
            canonical,
            "{\"😀\":333333333.3333333,\"�\":true}".as_bytes()
        );
    }
}

#[test]
fn claim_integer_outside_jcs_safe_range_has_a_typed_failure() {
    let value = serde_json::json!(9_007_199_254_740_992_u64);

    assert_eq!(
        (jcs_utf8_bytes(&LegacyJsonValue::from_json_value(&value)))
            .err()
            .map(IdentityReason::from),
        Some(IdentityReason::from(VcError::ClaimValueNotCanonical))
    );
}

#[test]
fn invalid_protobuf_claims_cannot_commit_as_null_or_discard_duplicate_members() {
    use reallyme_ssi_proto::generated::legacy_json::{
        __buffa::oneof::legacy_json_value::Kind, LegacyJsonMember, LegacyJsonObject,
    };
    let null = || LegacyJsonValue::default().with_kind(Kind::NullValue(true));
    let member = || {
        LegacyJsonMember::default()
            .with_name("x")
            .with_value(null())
    };
    let object = |members: Vec<LegacyJsonMember>| {
        let mut record = LegacyJsonObject::default();
        record.members = members.into();
        LegacyJsonValue::default().with_kind(Kind::ObjectValue(Box::new(record)))
    };
    for value in [
        LegacyJsonValue::default(),
        LegacyJsonValue::default().with_kind(Kind::NullValue(false)),
        LegacyJsonValue::default().with_kind(Kind::RealValue(f64::NAN)),
        LegacyJsonValue::default().with_kind(Kind::RealValue(f64::INFINITY)),
        object(vec![LegacyJsonMember::default().with_name("x")]),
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
    use reallyme_ssi_proto::generated::legacy_json::{
        __buffa::oneof::legacy_json_value::Kind, LegacyJsonArray,
    };
    let mut claim = LegacyJsonValue::default().with_kind(Kind::BooleanValue(true));
    for _ in 0..65 {
        let mut array = LegacyJsonArray::default();
        array.values.push(claim);
        claim = LegacyJsonValue::default().with_kind(Kind::ArrayValue(Box::new(array)));
    }
    assert!(matches!(
        jcs_utf8_bytes(&claim),
        Err(VcError::ClaimValueNotCanonical)
    ));
}
