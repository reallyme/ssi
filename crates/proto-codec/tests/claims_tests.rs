// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::unwrap_used)]
//! Tests for owned and borrowed authenticated claim-map validation.

use buffa::{Message, MessageView};
use reallyme_credential_claims::MAX_CLAIM_PATH_SEGMENT_BYTES;
use reallyme_ssi_proto::generated::proto::identity::credential::disclosure::v1::{
    claim_value::Kind, AuthenticatedClaim, AuthenticatedClaimMap, AuthenticatedClaimMapView,
    ClaimValue, ClaimValueMember, ClaimValueObject,
};
use reallyme_ssi_proto_codec::claims::{
    top_level_claim_path, validate_authenticated_claim_map, validate_authenticated_claim_map_view,
    AuthenticatedClaimMapError, AuthenticatedClaimMapErrorReason as Reason,
};
use zeroize::Zeroizing;

#[test]
fn top_level_claim_paths_preserve_one_canonical_object_field() {
    for (field, expected) in [
        ("family_name", "/claims/family_name"),
        ("a/b~c", "/claims/a~1b~0c"),
        ("0", "/claims/~20"),
        ("018", "/claims/~2018"),
        ("~2018", "/claims/~02018"),
        ("/", "/claims/~1"),
    ] {
        let path = top_level_claim_path(field).unwrap();
        assert_eq!(path.as_str(), expected);
        assert_eq!(
            validate(vec![AuthenticatedClaim::default()
                .with_claim_path(path)
                .with_value(
                    ClaimValue::default().with_kind(Kind::NullValue(Box::default()))
                )]),
            Ok(())
        );
    }
    let longest = "/".repeat(MAX_CLAIM_PATH_SEGMENT_BYTES);
    let path = top_level_claim_path(&longest).unwrap();
    assert_eq!(
        path.as_str().strip_prefix("/claims/"),
        Some("~1".repeat(MAX_CLAIM_PATH_SEGMENT_BYTES).as_str())
    );
}

#[test]
fn top_level_claim_paths_reject_invalid_raw_fields() {
    for field in ["", " ", ".", "..", "*", "foo\0bar", "line\nbreak"] {
        assert_eq!(top_level_claim_path(field), Err(Reason::InvalidPath.into()));
    }
    let longest = "é".repeat(MAX_CLAIM_PATH_SEGMENT_BYTES.checked_div("é".len()).unwrap());
    assert!(top_level_claim_path(&longest).is_ok());
    let oversized = format!("{longest}é");
    assert_eq!(
        top_level_claim_path(&oversized),
        Err(Reason::InvalidPath.into())
    );
}

#[test]
fn claim_map_errors_project_to_stable_protobuf_reasons() {
    use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as Proto;
    for (reason, expected) in [
        (
            Reason::EmptyMap,
            Proto::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_INVALID_CLAIM,
        ),
        (
            Reason::MissingValue,
            Proto::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_INVALID_CLAIM,
        ),
        (
            Reason::InvalidPath,
            Proto::IDENTITY_CORE_ERROR_REASON_CLAIMS_INVALID_CLAIM_PATH,
        ),
        (
            Reason::InvalidValue,
            Proto::IDENTITY_CORE_ERROR_REASON_CLAIMS_VALUE_TYPE_MISMATCH,
        ),
        (
            Reason::ResourceLimit,
            Proto::IDENTITY_CORE_ERROR_REASON_CLAIMS_VALUE_LIMIT_EXCEEDED,
        ),
    ] {
        assert_eq!(
            Proto::from(AuthenticatedClaimMapError::from(reason)),
            expected
        );
    }
}

fn validate(claims: Vec<AuthenticatedClaim>) -> Result<(), Reason> {
    let map = AuthenticatedClaimMap::default().with_claims(claims);
    let owned = validate_authenticated_claim_map(&map).map_err(|error| error.0);
    let bytes = Zeroizing::new(map.encode_to_vec());
    let view = AuthenticatedClaimMapView::decode_view(bytes.as_slice()).unwrap();
    assert_eq!(
        owned,
        validate_authenticated_claim_map_view(&view).map_err(|error| error.0)
    );
    owned
}

fn claim(path: &str, kind: Kind) -> AuthenticatedClaim {
    AuthenticatedClaim::default()
        .with_claim_path(path)
        .with_value(ClaimValue::default().with_kind(kind))
}

#[test]
fn borrowed_claim_map_preserves_null_and_checks_typed_values() {
    assert_eq!(
        validate(vec![
            claim("/claims/result", Kind::BooleanValue(false)),
            claim(
                "/claims/issued",
                Kind::DateTimeValue("2026-12-11T00:00:00Z".into())
            ),
            claim("/claims/date", Kind::DateValue("2024-02-29".into())),
            claim("/claims/decimal", Kind::DecimalValue("0.125".into())),
            claim("/claims/items/0", Kind::NullValue(Box::default())),
            claim("/claims/count", Kind::UnsignedValue(u64::MAX)),
        ]),
        Ok(())
    );
    assert_eq!(
        validate(vec![
            AuthenticatedClaim::default().with_claim_path("/claims/date")
        ]),
        Err(Reason::MissingValue)
    );
    assert_eq!(
        validate(vec![AuthenticatedClaim::default()
            .with_claim_path("/claims/date")
            .with_value(ClaimValue::default())]),
        Err(Reason::MissingValue)
    );
    for bad in [
        Kind::DateValue("2025-02-29".into()),
        Kind::DateTimeValue("2026-12-11".into()),
        Kind::DecimalValue("1e3".into()),
    ] {
        assert_eq!(
            validate(vec![claim("/claims/value", bad)]),
            Err(Reason::InvalidValue)
        );
    }
}

#[test]
fn borrowed_claim_map_rejects_duplicate_and_noncanonical_paths() {
    assert_eq!(validate(Vec::new()), Err(Reason::EmptyMap));
    assert_eq!(
        validate(vec![claim("/claims/items/01", Kind::BooleanValue(false))]),
        Err(Reason::InvalidPath)
    );
    assert_eq!(
        validate(vec![
            claim("/claims/value", Kind::BooleanValue(false)),
            claim("/claims/value", Kind::BooleanValue(true))
        ]),
        Err(Reason::InvalidPath)
    );
    let member = || {
        ClaimValueMember::default()
            .with_name("value")
            .with_value(ClaimValue::default().with_kind(Kind::UnsignedValue(1)))
    };
    assert_eq!(
        validate(vec![claim(
            "/claims/value",
            Kind::ObjectValue(Box::new(
                ClaimValueObject::default().with_members(vec![member(), member()])
            ))
        )]),
        Err(Reason::InvalidValue)
    );
    let text = "x".repeat(4097);
    assert_eq!(
        validate(vec![claim("/claims/value", Kind::StringValue(text.into()))]),
        Err(Reason::ResourceLimit)
    );
}
