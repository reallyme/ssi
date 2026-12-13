// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Byte compatibility at the Google Wallet delivery boundary.

#![allow(clippy::unwrap_used)]

use codec_base64url::base64url_to_bytes;
use identity_presentation_delivery_web_core::{
    GoogleWalletJwtSigner, GoogleWalletJwtSignerImpl, GoogleWalletObject, WebDeliveryError,
};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;
use serde_json::{json, Value};

#[path = "support.rs"]
mod support;

#[test]
fn wallet_object_preserves_null_subtitle_and_empty_modules() {
    let legacy = r#"{"id":"issuer.obj","class_id":"issuer.class","state":"ACTIVE","header":{"title":"Title"}}"#;
    let object: GoogleWalletObject = serde_json::from_str(legacy).unwrap();
    assert_eq!(
        serde_json::to_string(&object).unwrap(),
        r#"{"id":"issuer.obj","class_id":"issuer.class","state":"ACTIVE","header":{"title":"Title","subtitle":null},"text_modules":[]}"#
    );
    for invalid in [
        r#"{"id":"x","class_id":"y","state":"ACTIVE"}"#,
        r#"{"id":"x","class_id":"y","state":"ACTIVE","header":null}"#,
        r#"{"id":"x","class_id":"y","state":"ACTIVE","header":{"title":"title"},"text_modules":null}"#,
    ] {
        assert!(serde_json::from_str::<GoogleWalletObject>(invalid).is_err());
    }
}

#[test]
fn wallet_signer_keeps_existing_payload_bytes() {
    let key = support::gen_google_wallet_key();
    let signer = GoogleWalletJwtSignerImpl {
        issuer: "issuer@example.com",
        jwk: &key.jwk,
        private_key: &key.private,
    };
    let payload = br#"{"z":[null,18446744073709551615],"a":"line\n","z":[3,4]}"#;
    let legacy = json!({
        "iss": signer.issuer,
        "aud": "google",
        "typ": "savetowallet",
        "payload": serde_json::from_slice::<Value>(payload).unwrap(),
    });
    let compact = signer.sign_jwt(payload).unwrap();
    let part = compact.split('.').nth(1).unwrap();
    assert_eq!(
        base64url_to_bytes(part).unwrap(),
        serde_json::to_vec(&legacy).unwrap()
    );
    assert!(
        ((signer.sign_jwt(b"{")).err().map(IdentityReason::from)
            == Some(IdentityReason::from(WebDeliveryError::Serialization)))
    );
}
