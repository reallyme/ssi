// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Test coverage for this crate.
#![allow(missing_docs)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::panic)]
#![allow(clippy::expect_used)]

use reallyme_did_types::Service;
use reallyme_ssi_proto_codec::did::mapping::service::{service_from_proto, service_to_proto};
use reallyme_ssi_proto_codec::did::DidProtoCodecError;
use serde_json::json;

#[test]
fn service_json_to_proto_and_back() {
    let svc = Service {
        id: "svc1".into(),
        service_type: "LinkedDomains".into(),
        service_endpoint: serde_json::from_value::<reallyme_ssi_proto::generated::json::JsonValue>(
            json!({"origins": ["https://example.com"]}),
        )
        .unwrap(),
    };

    let proto = service_to_proto(&svc).unwrap();
    let back = service_from_proto(&proto).unwrap();

    assert_eq!(svc.id, back.id);
    assert_eq!(svc.service_type, back.service_type);
    assert_eq!(svc.service_endpoint, back.service_endpoint);
}

#[test]
fn service_endpoint_integers_round_trip_exactly() {
    let svc = Service {
        id: "svc-int".into(),
        service_type: "LinkedDomains".into(),
        service_endpoint: serde_json::from_value::<reallyme_ssi_proto::generated::json::JsonValue>(
            json!({
                "priority": 1,
                "negative": -7,
                "max_exact": 9_007_199_254_740_991_u64,
                "ratio": 0.5
            }),
        )
        .unwrap(),
    };

    let back = service_from_proto(&service_to_proto(&svc).unwrap()).unwrap();

    assert_eq!(
        serde_json::to_value(&back.service_endpoint).unwrap(),
        serde_json::to_value(&svc.service_endpoint).unwrap()
    );
    assert!(
        serde_json::to_value(&back.service_endpoint).unwrap()["priority"].is_i64()
            || serde_json::to_value(&back.service_endpoint).unwrap()["priority"].is_u64()
    );
    assert!(serde_json::to_value(&back.service_endpoint).unwrap()["ratio"].is_f64());
}

#[test]
fn service_endpoint_rejects_integers_beyond_exact_double_range() {
    for endpoint in [
        json!({"value": 9_007_199_254_740_992_u64}),
        json!({"value": u64::MAX}),
        json!({"value": i64::MIN}),
    ] {
        let svc = Service {
            id: "svc-big".into(),
            service_type: "LinkedDomains".into(),
            service_endpoint: serde_json::from_value::<
                reallyme_ssi_proto::generated::json::JsonValue,
            >(endpoint.clone())
            .unwrap(),
        };

        assert_eq!(
            service_to_proto(&svc).unwrap_err(),
            DidProtoCodecError::InvalidServiceEndpoint
        );
    }
}

#[test]
fn service_nesting_bound_applies_to_both_projections() {
    let mut service = Service {
        id: "svc-depth".into(),
        service_type: "LinkedDomains".into(),
        service_endpoint: serde_json::from_value::<reallyme_ssi_proto::generated::json::JsonValue>(
            json!(-0.0),
        )
        .unwrap(),
    };
    for _ in 0..32 {
        service.service_endpoint = serde_json::from_value::<
            reallyme_ssi_proto::generated::json::JsonValue,
        >(serde_json::Value::Array(vec![serde_json::to_value(
            &service.service_endpoint,
        )
        .unwrap()]))
        .unwrap();
    }
    let mut wire = service_to_proto(&service).unwrap();
    let back = service_from_proto(&wire).unwrap();
    let mut number = &back.service_endpoint;
    for _ in 0..32 {
        number = number.as_array().unwrap().first().unwrap();
    }
    assert!(serde_json::to_value(number)
        .unwrap()
        .as_f64()
        .unwrap()
        .is_sign_negative());

    service.service_endpoint = serde_json::from_value::<
        reallyme_ssi_proto::generated::json::JsonValue,
    >(serde_json::Value::Array(vec![serde_json::to_value(
        &service.service_endpoint,
    )
    .unwrap()]))
    .unwrap();
    assert_eq!(
        service_to_proto(&service).unwrap_err(),
        DidProtoCodecError::InvalidServiceEndpoint
    );

    use buffa_types::sensitive::{__buffa::oneof::value::Kind, ListValue, Value};
    let root = wire.service_endpoint.as_option_mut().unwrap();
    let child = core::mem::take(root);
    *root = Value {
        kind: Some(Kind::ListValue(Box::new(ListValue {
            values: vec![child].into(),
        }))),
    };
    assert_eq!(
        service_from_proto(&wire).unwrap_err(),
        DidProtoCodecError::InvalidServiceEndpoint
    );
}
