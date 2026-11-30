// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use ciborium::value::Value;
use reallyme_credential_status::RevocationStatus;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

use super::support::{bytes, claims, identifiers, integer, text, Fixture, IDENTIFIER_TYPE};

fn reject_list(fixture: &Fixture, list: Value) {
    let token = fixture.sign(&claims(65_530, list), IDENTIFIER_TYPE);
    let error = fixture.identifiers(&token).unwrap_err();
    assert_eq!(
        IdentityCoreErrorReason::from(error),
        IdentityCoreErrorReason::from(super::invalid_claims())
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn identifier_extensions_remain_authenticated_opaque_data() {
    let fixture = Fixture::new();
    let list = Value::Map(vec![
        (text("identifiers"), Value::Map(Vec::new())),
        (
            text("aggregation_uri"),
            text("https://issuer.example/aggregate"),
        ),
        (
            text("future"),
            Value::Array(vec![
                integer(1),
                Value::Map(vec![(integer(1), text("opaque"))]),
            ]),
        ),
    ]);
    let payload = bytes(&claims(65_530, list));
    let token = fixture.sign_bytes(&payload, fixture.options(IDENTIFIER_TYPE));
    let verified = fixture.identifiers(&token).unwrap();
    assert_eq!(verified.payload(), payload.as_slice());
    assert_eq!(verified.status(&[7]), Ok(RevocationStatus::Active));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn identifier_metadata_accepts_only_integer_and_text_labels() {
    let fixture = Fixture::new();
    let allowed = Value::Map(vec![
        (text("reason"), Value::Null),
        (integer(u64::MAX), Value::Array(Vec::new())),
        (Value::Integer(i64::MIN.into()), Value::Map(Vec::new())),
    ]);
    let token = fixture.sign(
        &claims(65_530, identifiers(vec![(Value::Bytes(vec![7]), allowed)])),
        IDENTIFIER_TYPE,
    );
    assert_eq!(
        fixture.identifiers(&token).unwrap().status(&[7]),
        Ok(RevocationStatus::Revoked)
    );
    for key in [
        Value::Bytes(vec![1]),
        Value::Array(Vec::new()),
        Value::Map(Vec::new()),
        Value::Null,
        Value::Bool(true),
        Value::Float(1.5),
        Value::Tag(0, Box::new(text("label"))),
    ] {
        // The malformed row need not match the requested identifier: the whole
        // authenticated schema must validate before an absence can mean active.
        reject_list(
            &fixture,
            identifiers(vec![(
                Value::Bytes(vec![8]),
                Value::Map(vec![(key, integer(1))]),
            )]),
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn identifier_extensions_reject_nontext_labels_and_wrong_aggregation_types() {
    let fixture = Fixture::new();
    for value in [
        Value::Null,
        Value::Bool(true),
        integer(1),
        Value::Bytes(vec![1]),
        Value::Array(Vec::new()),
        Value::Map(Vec::new()),
    ] {
        reject_list(
            &fixture,
            Value::Map(vec![
                (text("identifiers"), Value::Map(Vec::new())),
                (text("aggregation_uri"), value),
            ]),
        );
    }
    for key in [
        integer(1),
        Value::Bytes(vec![1]),
        Value::Array(Vec::new()),
        Value::Map(Vec::new()),
    ] {
        reject_list(
            &fixture,
            Value::Map(vec![
                (text("identifiers"), Value::Map(Vec::new())),
                (key, Value::Null),
            ]),
        );
    }
    reject_list(
        &fixture,
        Value::Map(vec![(
            text("aggregation_uri"),
            text("https://issuer.example"),
        )]),
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn identifier_extensions_keep_duplicate_depth_and_text_bounds() {
    let fixture = Fixture::new();
    for label in ["aggregation_uri", "future", "identifiers"] {
        reject_list(
            &fixture,
            Value::Map(vec![
                (text("identifiers"), Value::Map(Vec::new())),
                (text(label), text("https://issuer.example")),
                (text(label), text("https://issuer.example")),
            ]),
        );
    }
    let mut nested = Value::Null;
    for _ in 0..40 {
        nested = Value::Array(vec![nested]);
    }
    reject_list(
        &fixture,
        Value::Map(vec![
            (text("identifiers"), Value::Map(Vec::new())),
            (text("future"), nested),
        ]),
    );
    // URI and extension-label bounds are stricter than the envelope ceiling.
    for (key, value) in [
        (text("aggregation_uri"), text(&"a".repeat(4096))),
        (text(&"a".repeat(4096)), Value::Null),
    ] {
        reject_list(
            &fixture,
            Value::Map(vec![
                (text("identifiers"), Value::Map(Vec::new())),
                (key, value),
            ]),
        );
    }
}
