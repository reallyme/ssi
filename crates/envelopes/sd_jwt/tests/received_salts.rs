// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Interoperability at the boundary between local creation and wire decoding.
#![allow(clippy::expect_used)]

use reallyme_codec::base64url::bytes_to_base64url;
use reallyme_sd_jwt::{
    create_array_element_disclosure, create_object_property_disclosure, decode_disclosure,
};
use reallyme_ssi_proto::generated::json::JsonValue;
use serde_json::json;

#[test]
fn received_salt_is_an_opaque_string_while_issuance_enforces_random_byte_bounds() {
    for salt in ["YQ", "opaque:å+salt/2026", "A"] {
        for input in [json!([salt, "active", true]), json!([salt, true])] {
            let wire = bytes_to_base64url(input.to_string().as_bytes());
            let value = decode_disclosure(&wire).expect("valid external disclosure");
            assert_eq!(value.salt(), salt);
            assert_eq!(value.encoded(), wire);
        }
        assert!(create_object_property_disclosure(
            salt,
            "active",
            serde_json::from_value::<JsonValue>(json!(true)).expect("valid JSON fixture")
        )
        .is_err());
        assert!(create_array_element_disclosure(
            salt,
            serde_json::from_value::<JsonValue>(json!(true)).expect("valid JSON fixture")
        )
        .is_err());
    }
    for n in [15, 16, 64, 65] {
        let salt = bytes_to_base64url(&vec![2; n]);
        assert_eq!(
            create_array_element_disclosure(
                &salt,
                serde_json::from_value::<JsonValue>(json!(false)).expect("valid JSON fixture")
            )
            .is_ok(),
            (16..=64).contains(&n)
        );
    }
}

#[test]
fn malformed_salts_still_fail_before_disclosure_release() {
    for salt in [json!(""), json!(null), json!([]), json!(3), json!({})] {
        for input in [json!([salt, "active", true]), json!([salt, false])] {
            assert!(decode_disclosure(&bytes_to_base64url(input.to_string().as_bytes())).is_err());
        }
    }
}
