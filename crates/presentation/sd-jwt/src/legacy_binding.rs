// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_base64url::{base64url_to_bytes, bytes_to_base64url};
use reallyme_ssi_proto::generated::legacy_credential::LegacyMerkleKeyBindingClaims;
use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;
use reallyme_ssi_proto::generated::proto::identity::presentation::legacy::v1::LegacyMerkleBinding;
use serde::Deserialize;
use serde_json::Value;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::SdJwtVpError;

pub(crate) struct KeyBindingPayload(Value);

impl KeyBindingPayload {
    pub(crate) fn generated(&self) -> LegacyJsonValue {
        LegacyJsonValue::from_json_value(&self.0)
    }
}
impl Drop for KeyBindingPayload {
    fn drop(&mut self) {
        clear_value(&mut self.0);
    }
}
impl ZeroizeOnDrop for KeyBindingPayload {}

fn clear_value(value: &mut Value) {
    match core::mem::replace(value, Value::Null) {
        Value::String(mut text) => text.zeroize(),
        Value::Array(mut values) => values.iter_mut().for_each(clear_value),
        Value::Object(values) => {
            for (mut name, mut value) in values {
                name.zeroize();
                clear_value(&mut value);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

pub(crate) fn key_binding_payload(
    envelope_hash: &[u8],
    disclosure_hash: &[u8],
    aud: &str,
    nonce: &str,
    iat: u64,
) -> Result<KeyBindingPayload, SdJwtVpError> {
    let binding = LegacyMerkleBinding::default()
        .with_disclosure_set_hash(bytes_to_base64url(disclosure_hash));
    let claims = LegacyMerkleKeyBindingClaims::default()
        .with_sd_hash(bytes_to_base64url(envelope_hash))
        .with_binding(binding)
        .with_aud(aud.to_owned())
        .with_nonce(nonce.to_owned())
        .with_iat(iat);
    // Preserve serde_json's configured map ordering, including preserve_order
    // consumers. The generated record owns every field and the shared extension.
    let value = serde_json::to_value(&claims).map_err(|_| SdJwtVpError::Serialization)?;
    Ok(KeyBindingPayload(value))
}

pub(crate) fn decode_disclosure_set_hash(
    payload: &LegacyJsonValue,
) -> Result<Vec<u8>, SdJwtVpError> {
    let extension = LegacyMerkleBinding::deserialize(payload)
        .map_err(|_| SdJwtVpError::DisclosureSetMismatch)?;
    let encoded = extension
        .disclosure_set_hash
        .as_ref()
        .ok_or(SdJwtVpError::DisclosureSetMismatch)?;
    base64url_to_bytes(encoded.as_ref()).map_err(|error| {
        SdJwtVpError::Upstream(identity_core_primitives::map_codec_error::base64url(
            error,
            (SdJwtVpError::DisclosureSetMismatch).into(),
        ))
    })
}
