// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! JSON syntax adapter for the generated lossless, guarded value graph.

use core::fmt;

use buffa::{Inline, MessageField};
use serde::{
    de::{MapAccess, SeqAccess, Visitor},
    ser::{SerializeMap, SerializeSeq},
    Deserialize, Deserializer, Serialize, Serializer,
};
use serde_json::Value;

use crate::generated::legacy_json::{
    __buffa::oneof::legacy_json_value::Kind, LegacyJsonArray, LegacyJsonMember, LegacyJsonObject,
    LegacyJsonValue,
};
use crate::GuardedJsonString;

pub(crate) fn deserialize_required<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<MessageField<LegacyJsonValue, Inline<LegacyJsonValue>>, D::Error> {
    // A JSON null is a present value, rather than an absent protobuf message.
    LegacyJsonValue::deserialize(deserializer).map(MessageField::some)
}

impl LegacyJsonValue {
    /// Project into the legacy public JSON API after guarded decoding succeeds.
    ///
    /// The recipient must provide a wiping owner for the returned identifying
    /// data. Parsing never constructs this compatibility representation.
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        match &self.kind {
            None | Some(Kind::NullValue(_)) => Value::Null,
            Some(Kind::BooleanValue(value)) => Value::Bool(*value),
            Some(Kind::SignedValue(value)) => Value::Number((*value).into()),
            Some(Kind::UnsignedValue(value)) => Value::Number((*value).into()),
            Some(Kind::RealValue(value)) => {
                serde_json::Number::from_f64(*value).map_or(Value::Null, Value::Number)
            }
            Some(Kind::StringValue(value)) => Value::String(value.as_ref().to_owned()),
            Some(Kind::ArrayValue(array)) => {
                Value::Array(array.values.iter().map(Self::to_json_value).collect())
            }
            Some(Kind::ObjectValue(object)) => {
                // Select last-member-wins while everything still borrows the
                // guarded graph. Never create a plain key/value only to drop
                // it unwiped when a later duplicate replaces it. Insert names
                // in first-seen order to preserve preserve_order consumers.
                let last_values: std::collections::BTreeMap<&str, &Self> = object
                    .members
                    .iter()
                    .map(|member| (member.name.as_ref(), &*member.value))
                    .collect();
                let mut values = serde_json::Map::new();
                for member in &object.members {
                    let name = member.name.as_ref();
                    if !values.contains_key(name) {
                        let value = last_values.get(name).copied().unwrap_or(&member.value);
                        values.insert(name.to_owned(), value.to_json_value());
                    }
                }
                Value::Object(values)
            }
        }
    }

    /// Copy an existing public JSON value into the generated wiping graph.
    #[must_use]
    pub fn from_json_value(value: &Value) -> Self {
        let kind = match value {
            Value::Null => Kind::NullValue(true),
            Value::Bool(value) => Kind::BooleanValue(*value),
            Value::Number(number) => {
                if let Some(value) = number.as_u64() {
                    Kind::UnsignedValue(value)
                } else if let Some(value) = number.as_i64() {
                    Kind::SignedValue(value)
                } else {
                    // serde_json numbers are finite in this repository. Its
                    // public float conversion maps non-finite values to null.
                    number
                        .as_f64()
                        .map_or(Kind::NullValue(true), Kind::RealValue)
                }
            }
            Value::String(value) => Kind::StringValue(value.clone().into()),
            Value::Array(values) => {
                let mut array = LegacyJsonArray::default();
                array.values = values.iter().map(Self::from_json_value).collect();
                Kind::ArrayValue(Box::new(array))
            }
            Value::Object(values) => {
                let mut object = LegacyJsonObject::default();
                object.members = values
                    .iter()
                    .map(|(name, value)| {
                        LegacyJsonMember::default()
                            .with_name(name.clone())
                            .with_value(Self::from_json_value(value))
                    })
                    .collect();
                Kind::ObjectValue(Box::new(object))
            }
        };
        Self::default().with_kind(kind)
    }
}

impl Serialize for LegacyJsonValue {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match &self.kind {
            None | Some(Kind::NullValue(_)) => serializer.serialize_unit(),
            Some(Kind::BooleanValue(value)) => serializer.serialize_bool(*value),
            Some(Kind::SignedValue(value)) => serializer.serialize_i64(*value),
            Some(Kind::UnsignedValue(value)) => serializer.serialize_u64(*value),
            Some(Kind::RealValue(value)) => serializer.serialize_f64(*value),
            Some(Kind::StringValue(value)) => value.serialize(serializer),
            Some(Kind::ArrayValue(array)) => {
                let mut sequence = serializer.serialize_seq(Some(array.values.len()))?;
                for value in &array.values {
                    sequence.serialize_element(value)?;
                }
                sequence.end()
            }
            Some(Kind::ObjectValue(object)) => {
                let mut map = serializer.serialize_map(Some(object.members.len()))?;
                for member in &object.members {
                    map.serialize_entry(&member.name, &*member.value)?;
                }
                map.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for LegacyJsonValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct JsonVisitor;

        impl<'de> Visitor<'de> for JsonVisitor {
            type Value = LegacyJsonValue;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON value")
            }

            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(LegacyJsonValue::default().with_kind(Kind::NullValue(true)))
            }

            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                self.visit_unit()
            }

            fn visit_some<D: Deserializer<'de>>(
                self,
                deserializer: D,
            ) -> Result<Self::Value, D::Error> {
                LegacyJsonValue::deserialize(deserializer)
            }

            fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<Self::Value, E> {
                Ok(LegacyJsonValue::default().with_kind(Kind::BooleanValue(value)))
            }

            fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Self::Value, E> {
                Ok(LegacyJsonValue::default().with_kind(Kind::SignedValue(value)))
            }

            fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(LegacyJsonValue::default().with_kind(Kind::UnsignedValue(value)))
            }

            fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<Self::Value, E> {
                // Match serde_json::Value's treatment of non-finite values
                // supplied by a non-JSON Serde deserializer.
                let kind = if value.is_finite() {
                    Kind::RealValue(value)
                } else {
                    Kind::NullValue(true)
                };
                Ok(LegacyJsonValue::default().with_kind(kind))
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                self.visit_string(value.to_owned())
            }

            fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Self::Value, E> {
                Ok(LegacyJsonValue::default().with_kind(Kind::StringValue(value.into())))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut input: A) -> Result<Self::Value, A::Error> {
                let mut array = LegacyJsonArray::default();
                while let Some(value) = input.next_element::<LegacyJsonValue>()? {
                    array.values.push(value);
                }
                Ok(LegacyJsonValue::default().with_kind(Kind::ArrayValue(Box::new(array))))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut input: A) -> Result<Self::Value, A::Error> {
                let mut object = LegacyJsonObject::default();
                let mut positions = buffa::sensitive::Map::<GuardedJsonString, usize>::default();
                while let Some(name) = input.next_key::<GuardedJsonString>()? {
                    let value = input.next_value::<LegacyJsonValue>()?;
                    if let Some(index) = positions.get(&name) {
                        // Preserve serde_json's last-value-wins behavior while
                        // wiping the replaced value and the redundant key.
                        let member = object.members.get_mut(*index).ok_or_else(|| {
                            serde::de::Error::custom("invalid JSON member position")
                        })?;
                        member.value = MessageField::some(value);
                    } else {
                        positions.insert(name.clone(), object.members.len());
                        object.members.push(
                            LegacyJsonMember::default()
                                .with_name(name)
                                .with_value(value),
                        );
                    }
                }
                Ok(LegacyJsonValue::default().with_kind(Kind::ObjectValue(Box::new(object))))
            }
        }

        deserializer.deserialize_any(JsonVisitor)
    }
}
