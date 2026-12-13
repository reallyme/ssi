// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Borrowed Serde bridge from the generated guarded JSON value graph.
//!
//! Compatibility decoders can consume the schema directly, preserving integer
//! variants and null without projecting identifying data into an owned map.

use serde::de::{value::MapDeserializer, value::SeqDeserializer, IntoDeserializer, Visitor};
use serde::Deserializer;

use crate::generated::legacy_json::{__buffa::oneof::legacy_json_value::Kind, LegacyJsonValue};

impl LegacyJsonValue {
    /// Borrow a JSON object member with the legacy last-member-wins semantics.
    /// Security boundaries must reject duplicates before trusting the result.
    pub fn get(&self, name: &str) -> Option<&Self> {
        let Some(Kind::ObjectValue(object)) = &self.kind else {
            return None;
        };
        object
            .members
            .iter()
            .rev()
            .find(|member| member.name.as_ref() == name)
            .map(|member| &*member.value)
    }

    /// Borrow a JSON string without creating an unprotected copy.
    pub fn as_str(&self) -> Option<&str> {
        match &self.kind {
            Some(Kind::StringValue(value)) => Some(value.as_ref()),
            _ => None,
        }
    }

    /// Read an integer with the legacy JSON unsigned-integer admission rules.
    /// Floating-point values, including integral floats, remain distinct.
    pub fn as_u64(&self) -> Option<u64> {
        match &self.kind {
            Some(Kind::UnsignedValue(value)) => Some(*value),
            Some(Kind::SignedValue(value)) => u64::try_from(*value).ok(),
            _ => None,
        }
    }

    /// Borrow JSON array elements from their generated wiping owners.
    pub fn as_array(&self) -> Option<&[Self]> {
        match &self.kind {
            Some(Kind::ArrayValue(value)) => Some(&value.values),
            _ => None,
        }
    }

    fn is_null(&self) -> bool {
        matches!(&self.kind, None | Some(Kind::NullValue(_)))
    }
}

impl<'de> IntoDeserializer<'de, serde_json::Error> for &'de LegacyJsonValue {
    type Deserializer = Self;
    fn into_deserializer(self) -> Self {
        self
    }
}

impl<'de> Deserializer<'de> for &'de LegacyJsonValue {
    type Error = serde_json::Error;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match &self.kind {
            None | Some(Kind::NullValue(_)) => visitor.visit_unit(),
            Some(Kind::BooleanValue(value)) => visitor.visit_bool(*value),
            Some(Kind::SignedValue(value)) => visitor.visit_i64(*value),
            Some(Kind::UnsignedValue(value)) => visitor.visit_u64(*value),
            Some(Kind::RealValue(value)) => visitor.visit_f64(*value),
            Some(Kind::StringValue(value)) => visitor.visit_borrowed_str(value.as_ref()),
            Some(Kind::ArrayValue(value)) => {
                let mut sequence = SeqDeserializer::new(value.values.iter());
                let result = visitor.visit_seq(&mut sequence)?;
                sequence.end()?;
                Ok(result)
            }
            Some(Kind::ObjectValue(value)) => {
                // Match the existing owned JSON compatibility map without
                // copying or dropping any identifying key or value. Its
                // default order is lexical and duplicate values select last.
                let members: std::collections::BTreeMap<&str, &LegacyJsonValue> = value
                    .members
                    .iter()
                    .map(|member| (member.name.as_ref(), &*member.value))
                    .collect();
                let mut map = MapDeserializer::new(members.into_iter());
                let result = visitor.visit_map(&mut map)?;
                map.end()?;
                Ok(result)
            }
        }
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        if self.is_null() {
            visitor.visit_none()
        } else {
            visitor.visit_some(self)
        }
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        match &self.kind {
            Some(Kind::StringValue(value)) => visitor.visit_enum(
                serde::de::value::BorrowedStrDeserializer::<Self::Error>::new(value.as_ref()),
            ),
            Some(Kind::ObjectValue(value)) => {
                let members: std::collections::BTreeMap<&str, &LegacyJsonValue> = value
                    .members
                    .iter()
                    .map(|member| (member.name.as_ref(), &*member.value))
                    .collect();
                if members.len() != 1 {
                    return Err(serde::de::Error::custom("invalid JSON enum"));
                }
                serde::de::value::MapAccessDeserializer::new(MapDeserializer::new(
                    members.into_iter(),
                ))
                .deserialize_enum(name, variants, visitor)
            }
            _ => Err(serde::de::Error::custom("invalid JSON enum")),
        }
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        // The complete source graph remains guarded by its original owner.
        visitor.visit_unit()
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf unit unit_struct seq tuple tuple_struct map struct identifier
    }
}
