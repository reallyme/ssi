// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use serde_json::Value;
use zeroize::Zeroize;

pub(crate) fn zeroize_json_value(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(values) => {
            for value in values {
                zeroize_json_value(value);
            }
        }
        Value::Object(values) => {
            // JSON object keys can themselves be identifying claim names. Taking the
            // map lets us clear both keys and values instead of only clearing values.
            for (mut key, mut value) in core::mem::take(values) {
                key.zeroize();
                zeroize_json_value(&mut value);
            }
        }
        Value::Bool(_) | Value::Number(_) => *value = Value::Null,
        Value::Null => {}
    }
}

pub(crate) fn zeroize_strings(values: &mut Vec<String>) {
    for value in values.iter_mut() {
        value.zeroize();
    }
    values.clear();
}

/// Wiping adapter for the legacy public serde_json value representation.
/// Decode into the generated guarded graph first so partial parsing is owned.
pub(crate) struct JsonOwner(Value);

impl JsonOwner {
    pub(crate) fn new(value: Value) -> Self {
        Self(value)
    }
    pub(crate) fn take(&mut self) -> Value {
        core::mem::take(&mut self.0)
    }
    pub(crate) fn parse(input: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(input)
    }
}
impl core::ops::Deref for JsonOwner {
    type Target = Value;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl core::ops::DerefMut for JsonOwner {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}
impl Drop for JsonOwner {
    fn drop(&mut self) {
        zeroize_json_value(&mut self.0);
    }
}
impl zeroize::ZeroizeOnDrop for JsonOwner {}

impl<'de> serde::Deserialize<'de> for JsonOwner {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let guarded = <reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue as
            serde::Deserialize>::deserialize(deserializer)?;
        Ok(Self(guarded.to_json_value()))
    }
}

/// Serialize generated JSON without ever growing a buffer containing plaintext.
/// Counting writes retain no input; the second pass writes into an exact slice.
pub(crate) fn serialize_json<T: serde::Serialize + ?Sized>(
    value: &T,
) -> Result<zeroize::Zeroizing<Vec<u8>>, crate::SdJwtEnvelopeError> {
    use std::io::{Error, ErrorKind, Write};
    struct Length(usize);
    impl Write for Length {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self
                .0
                .checked_add(bytes.len())
                .ok_or(Error::from(ErrorKind::WriteZero))?;
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut length = Length(0);
    serde_json::to_writer(&mut length, value)?;
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(length.0)
        .map_err(|_| crate::SdJwtEnvelopeError::Serialization)?;
    bytes.resize(length.0, 0);
    let mut remaining = bytes.as_mut_slice();
    serde_json::to_writer(&mut remaining, value)?;
    if !remaining.is_empty() {
        return Err(crate::SdJwtEnvelopeError::Serialization);
    }
    Ok(bytes)
}
