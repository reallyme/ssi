// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt;

use buffa::bytes::Buf;
use buffa::json_helpers::ProtoStringJson;
use buffa::{DecodeError, FieldPayload, ProtoString, WirePayload};
use buffa_types::sensitive::SecretString;
use serde::{
    de::{EnumAccess, VariantAccess, Visitor},
    Deserialize, Deserializer, Serialize, Serializer,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Wipe-owning UTF-8 for compatibility projections using Serde.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GuardedJsonString<const LEGACY_LABEL: bool = false>(SecretString);

/// Guarded enum label with the legacy Serde unit-variant admission rules.
pub type GuardedJsonLabel = GuardedJsonString<true>;

impl<const LEGACY_LABEL: bool> From<String> for GuardedJsonString<LEGACY_LABEL> {
    fn from(value: String) -> Self {
        Self(value.into())
    }
}

impl<const LEGACY_LABEL: bool> AsRef<str> for GuardedJsonString<LEGACY_LABEL> {
    fn as_ref(&self) -> &str {
        self.0.as_ref()
    }
}

impl<const LEGACY_LABEL: bool> core::ops::Deref for GuardedJsonString<LEGACY_LABEL> {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_ref()
    }
}

impl<const LEGACY_LABEL: bool> Zeroize for GuardedJsonString<LEGACY_LABEL> {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl<const LEGACY_LABEL: bool> ZeroizeOnDrop for GuardedJsonString<LEGACY_LABEL> {}

impl<const LEGACY_LABEL: bool> ProtoString for GuardedJsonString<LEGACY_LABEL> {
    fn from_wire(payload: WirePayload<'_>) -> Result<Self, DecodeError> {
        SecretString::from_wire(payload).map(Self)
    }

    fn decode_length_delimited(payload: &mut FieldPayload<impl Buf>) -> Result<Self, DecodeError> {
        SecretString::decode_length_delimited(payload).map(Self)
    }
}

impl<const LEGACY_LABEL: bool> Serialize for GuardedJsonString<LEGACY_LABEL> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self)
    }
}

impl<'de, const LEGACY_LABEL: bool> Deserialize<'de> for GuardedJsonString<LEGACY_LABEL> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if !LEGACY_LABEL {
            return SecretString::deserialize_json(deserializer).map(Self);
        }

        // Legacy unit enums admit a string or a one-member object with a null
        // value. Use the deserializer's enum framing to check both forms.
        struct LabelVisitor;
        impl<'de> Visitor<'de> for LabelVisitor {
            type Value = SecretString;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a legacy enum label")
            }

            fn visit_enum<A: EnumAccess<'de>>(self, input: A) -> Result<Self::Value, A::Error> {
                let (label, value) = input.variant::<GuardedJsonString>()?;
                value.unit_variant()?;
                Ok(label.0)
            }
        }

        deserializer
            .deserialize_enum("LegacyLabel", &[], LabelVisitor)
            .map(Self)
    }
}
