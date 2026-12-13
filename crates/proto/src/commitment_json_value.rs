// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::bytes::Buf;
use buffa::json_helpers::ProtoStringJson;
use buffa::{DecodeError, FieldPayload, ProtoBytes, WirePayload};
use buffa_types::sensitive::SecretString;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::value::RawValue;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::GuardedBytes;

/// Guarded JSON value bytes for an existing claim commitment format.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CommitmentJsonValue(GuardedBytes);

impl CommitmentJsonValue {
    /// Upper bound for the existing commitment encoder and JSON projection.
    pub const MAX_BYTES: usize = 4096;
}

impl From<Vec<u8>> for CommitmentJsonValue {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes.into())
    }
}

impl AsRef<[u8]> for CommitmentJsonValue {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl core::ops::Deref for CommitmentJsonValue {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_ref()
    }
}

impl Zeroize for CommitmentJsonValue {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for CommitmentJsonValue {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for CommitmentJsonValue {}

impl ProtoBytes for CommitmentJsonValue {
    fn from_wire(payload: WirePayload<'_>) -> Result<Self, DecodeError> {
        if payload.len() > Self::MAX_BYTES {
            return Err(DecodeError::MessageTooLarge);
        }
        serde_json::from_slice::<&RawValue>(payload.as_slice())
            .map_err(|_| DecodeError::Custom("invalid commitment value JSON"))?;
        GuardedBytes::from_wire(payload).map(Self)
    }

    fn decode_length_delimited(payload: &mut FieldPayload<impl Buf>) -> Result<Self, DecodeError> {
        if payload.remaining() > Self::MAX_BYTES {
            return Err(DecodeError::MessageTooLarge);
        }
        let value = GuardedBytes::decode_length_delimited(payload)?;
        serde_json::from_slice::<&RawValue>(value.as_slice())
            .map_err(|_| DecodeError::Custom("invalid commitment value JSON"))?;
        Ok(Self(value))
    }
}

impl Serialize for CommitmentJsonValue {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.len() > Self::MAX_BYTES {
            return Err(serde::ser::Error::custom(
                "commitment value JSON exceeds limit",
            ));
        }
        // A borrowed raw value validates the framing and emits the original
        // JSON bytes. Passing through a protobuf Value would round integers.
        let raw: &RawValue = serde_json::from_slice(self)
            .map_err(|_| serde::ser::Error::custom("invalid commitment value JSON"))?;
        raw.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for CommitmentJsonValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = <&RawValue>::deserialize(deserializer)?;
        let bytes = raw.get().as_bytes();
        if bytes.len() > Self::MAX_BYTES {
            return Err(serde::de::Error::custom(
                "commitment value JSON exceeds limit",
            ));
        }
        // Borrow from the already guarded input, then take an exact copy. A
        // JSON value tree would lose the numeric spelling of signed values.
        Ok(bytes.to_vec().into())
    }
}

pub(crate) fn deserialize_legacy_claim_path<'de, D>(
    deserializer: D,
) -> Result<SecretString, D::Error>
where
    D: serde::Deserializer<'de>,
{
    // The legacy required string rejects null. ProtoJSON normally defaults it.
    SecretString::deserialize_json(deserializer)
}
