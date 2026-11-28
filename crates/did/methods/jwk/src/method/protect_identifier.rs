// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Guard JSON admission and every intermediate encoding of a public identifier.

use reallyme_codec::base64url::bytes_to_base64url;
use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;
use serde_json::Value;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::{DidJwkError, DidJwkErrorReason, DidJwkIdentifier};

pub(super) fn decode_identifier(json: &[u8]) -> Result<DidJwkIdentifier, DidJwkError> {
    identity_core_primitives::validate_json::validate_json(json)
        .map_err(|_| DidJwkError::new(DidJwkErrorReason::InvalidJson))?;
    let guarded: LegacyJsonValue = serde_json::from_slice(json)
        .map_err(|_| DidJwkError::new(DidJwkErrorReason::InvalidJson))?;
    let identifier = DidJwkIdentifier {
        jwk: guarded.to_json_value(),
    };
    drop(guarded);
    // Install the domain owner before key/metadata validation can fail. The
    // compatibility Value is never used to parse incomplete untrusted input.
    super::validate_public_jwk(&identifier.jwk)?;
    Ok(identifier)
}

impl core::fmt::Debug for DidJwkIdentifier {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("DidJwkIdentifier([REDACTED])")
    }
}

impl Zeroize for DidJwkIdentifier {
    fn zeroize(&mut self) {
        clear_value(&mut self.jwk);
    }
}
impl Drop for DidJwkIdentifier {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl ZeroizeOnDrop for DidJwkIdentifier {}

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

pub(super) fn encode_json(value: &Value) -> Result<reallyme_ssi_proto::GuardedBytes, DidJwkError> {
    let generated = LegacyJsonValue::from_json_value(value);
    identity_core_primitives::encode_json::encode_guarded_json(&generated)
        .map_err(|_| DidJwkError::new(DidJwkErrorReason::SerializationFailed))
}

pub(super) fn encode_identifier(prefix: &str, json: &[u8]) -> Result<String, DidJwkError> {
    let encoded = Zeroizing::new(bytes_to_base64url(json));
    join(&[prefix, encoded.as_str()])
}

pub(super) fn append_fragment(did: &str, fragment: &str) -> Result<String, DidJwkError> {
    join(&[did, fragment])
}

fn join(parts: &[&str]) -> Result<String, DidJwkError> {
    let invalid = || DidJwkError::new(DidJwkErrorReason::SerializationFailed);
    let length = parts
        .iter()
        .try_fold(0usize, |length, part| length.checked_add(part.len()))
        .ok_or_else(invalid)?;
    let mut text = Zeroizing::new(String::new());
    text.try_reserve_exact(length).map_err(|_| invalid())?;
    for part in parts {
        text.push_str(part);
    }
    // Ownership of a returned public DID belongs to the caller. No temporary
    // buffer containing its identifier is retired without wiping it first.
    Ok(core::mem::take(&mut *text))
}
