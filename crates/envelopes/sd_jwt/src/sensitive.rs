// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;
use zeroize::Zeroize;

pub(crate) fn zeroize_json_value(value: &mut LegacyJsonValue) {
    value.zeroize();
}

pub(crate) fn zeroize_strings(values: &mut Vec<String>) {
    for value in values.iter_mut() {
        value.zeroize();
    }
    values.clear();
}

/// Keeps the generated claim tree guarded while extracting selected children.
pub(crate) struct JsonOwner(LegacyJsonValue);

impl JsonOwner {
    pub(crate) fn new(value: LegacyJsonValue) -> Self {
        Self(value)
    }
    pub(crate) fn take(&mut self) -> LegacyJsonValue {
        core::mem::take(&mut self.0)
    }
    pub(crate) fn decode(
        input: &[u8],
        limits: Option<&reallyme_codec::json::CodecJsonLimits>,
    ) -> Result<Self, reallyme_codec::json::CodecErrorReason> {
        let decoded =
            reallyme_codec::json::decode(input, limits).map_err(|error| error.reason())?;
        LegacyJsonValue::try_from(&decoded).map(Self::from_generated)
    }
    pub(crate) fn from_generated(guarded: LegacyJsonValue) -> Self {
        Self(guarded)
    }
    pub(crate) fn parse(input: &[u8]) -> Result<Self, crate::SdJwtEnvelopeError> {
        Self::decode(input, None).map_err(|_| crate::SdJwtEnvelopeError::Serialization)
    }
}
impl core::ops::Deref for JsonOwner {
    type Target = LegacyJsonValue;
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
