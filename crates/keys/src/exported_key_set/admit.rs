// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{cell::Cell, collections::BTreeSet, fmt, marker::PhantomData};

use buffa_types::sensitive::SecretString;
use serde::{
    de::{DeserializeSeed, Error, MapAccess, Visitor},
    Deserialize, Deserializer,
};
use zeroize::Zeroizing;

use super::{
    KeySetExport, MAX_EXPORTED_KEY_ENTRIES, MAX_EXPORTED_PRIVATE_KEY_BYTES,
    MAX_EXPORTED_PUBLIC_KEY_BYTES, MAX_VERIFICATION_METHOD_ID_BYTES,
};

pub(super) fn decode_key_set<'de, D: Deserializer<'de>>(
    input: D,
) -> Result<KeySetExport, D::Error> {
    let fields = Cell::new((false, false));
    let decoded = KeySetExport::deserialize(KeySetInput(input, &fields))?;
    if fields.get() != (true, true) {
        return Err(D::Error::custom("missing key export map"));
    }
    Ok(decoded)
}

// Keep the legacy presence, resource, and duplicate constraints at admission.
// The generated message supplies the field and entry types.
struct KeySetInput<'a, D>(D, &'a Cell<(bool, bool)>);

impl<'de, D: Deserializer<'de>> Deserializer<'de> for KeySetInput<'_, D> {
    type Error = D::Error;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.0.deserialize_map(KeySetVisitor(visitor, self.1))
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char str string bytes byte_buf
        option unit unit_struct newtype_struct seq tuple tuple_struct map struct
        enum identifier ignored_any
    }
}

struct KeySetVisitor<'a, V>(V, &'a Cell<(bool, bool)>);

impl<'de, V: Visitor<'de>> Visitor<'de> for KeySetVisitor<'_, V> {
    type Value = V::Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a key set object")
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        self.0.visit_map(KeySetFields {
            map,
            fields: self.1,
            maximum: MAX_EXPORTED_PUBLIC_KEY_BYTES,
        })
    }
}

struct KeySetFields<'a, A> {
    map: A,
    fields: &'a Cell<(bool, bool)>,
    maximum: usize,
}

impl<'de, A: MapAccess<'de>> MapAccess<'de> for KeySetFields<'_, A> {
    type Error = A::Error;

    fn next_key_seed<S: DeserializeSeed<'de>>(
        &mut self,
        seed: S,
    ) -> Result<Option<S::Value>, Self::Error> {
        let Some(key) = self.map.next_key::<InputField>()? else {
            return Ok(None);
        };
        let (private, public) = self.fields.get();
        match key.0.as_str() {
            "private" => {
                self.fields.set((true, public));
                self.maximum = MAX_EXPORTED_PRIVATE_KEY_BYTES;
            }
            "public" => {
                self.fields.set((private, true));
                self.maximum = MAX_EXPORTED_PUBLIC_KEY_BYTES;
            }
            _ => return Err(A::Error::custom("unrecognized key export map")),
        }
        seed.deserialize(ValidatedText::new(key.0)).map(Some)
    }

    fn next_value_seed<S: DeserializeSeed<'de>>(
        &mut self,
        seed: S,
    ) -> Result<S::Value, Self::Error> {
        self.map.next_value_seed(KeyMapSeed(seed, self.maximum))
    }
}

struct KeyMapSeed<S>(S, usize);

impl<'de, S: DeserializeSeed<'de>> DeserializeSeed<'de> for KeyMapSeed<S> {
    type Value = S::Value;

    fn deserialize<D: Deserializer<'de>>(self, input: D) -> Result<S::Value, D::Error> {
        self.0.deserialize(KeyMapInput(input, self.1))
    }
}

struct KeyMapInput<D>(D, usize);

impl<'de, D: Deserializer<'de>> Deserializer<'de> for KeyMapInput<D> {
    type Error = D::Error;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.0.deserialize_map(KeyMapVisitor(visitor, self.1))
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        // Both fields must be JSON objects. A present null must fail in the
        // map decoder instead of being translated into an absent message.
        visitor.visit_some(self)
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char str string bytes byte_buf
        unit unit_struct newtype_struct seq tuple tuple_struct map struct
        enum identifier ignored_any
    }
}

struct KeyMapVisitor<V>(V, usize);

impl<'de, V: Visitor<'de>> Visitor<'de> for KeyMapVisitor<V> {
    type Value = V::Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a bounded map of key identifiers to strings")
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        self.0.visit_map(KeyEntries {
            map,
            seen: BTreeSet::new(),
            maximum: self.1,
        })
    }
}

struct KeyEntries<A> {
    map: A,
    seen: BTreeSet<SecretString>,
    maximum: usize,
}

impl<'de, A: MapAccess<'de>> MapAccess<'de> for KeyEntries<A> {
    type Error = A::Error;

    fn next_key_seed<S: DeserializeSeed<'de>>(
        &mut self,
        seed: S,
    ) -> Result<Option<S::Value>, Self::Error> {
        let Some(id) = self
            .map
            .next_key_seed(BoundedString(MAX_VERIFICATION_METHOD_ID_BYTES))?
        else {
            return Ok(None);
        };
        if self.seen.len() >= MAX_EXPORTED_KEY_ENTRIES {
            return Err(A::Error::custom("key export entry count exceeds limit"));
        }
        if !self.seen.insert(SecretString::from(id.as_str())) {
            return Err(A::Error::custom("duplicate key export identifier"));
        }
        seed.deserialize(ValidatedText::new(id)).map(Some)
    }

    fn next_value_seed<S: DeserializeSeed<'de>>(
        &mut self,
        seed: S,
    ) -> Result<S::Value, Self::Error> {
        let value = self.map.next_value_seed(BoundedString(self.maximum))?;
        seed.deserialize(ValidatedText::new(value))
    }
}

// Generated ProtoJSON uses Option to distinguish null from a scalar map
// value. The admission reader has already required a string, so present it
// as a non-null, borrowed scalar while keeping the temporary guarded.
struct ValidatedText<E>(Zeroizing<String>, PhantomData<E>);

impl<E> ValidatedText<E> {
    fn new(text: Zeroizing<String>) -> Self {
        Self(text, PhantomData)
    }
}

impl<'de, E: Error> Deserializer<'de> for ValidatedText<E> {
    type Error = E;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, E> {
        visitor.visit_str(&self.0)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, E> {
        visitor.visit_some(self)
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char str string bytes byte_buf
        unit unit_struct newtype_struct seq tuple tuple_struct map struct
        enum identifier ignored_any
    }
}

// Keep unknown top-level field names guarded as they can contain arbitrary
// input. Buffa still decides which names the schema accepts.
struct InputField(Zeroizing<String>);

impl<'de> Deserialize<'de> for InputField {
    fn deserialize<D: Deserializer<'de>>(self_input: D) -> Result<Self, D::Error> {
        BoundedString(MAX_VERIFICATION_METHOD_ID_BYTES)
            .deserialize(self_input)
            .map(Self)
    }
}

struct BoundedString(usize);

impl<'de> DeserializeSeed<'de> for BoundedString {
    type Value = Zeroizing<String>;

    fn deserialize<D: Deserializer<'de>>(self, decoder: D) -> Result<Self::Value, D::Error> {
        decoder.deserialize_string(self)
    }
}

impl<'de> Visitor<'de> for BoundedString {
    type Value = Zeroizing<String>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a bounded key export string")
    }

    fn visit_str<E: Error>(self, value: &str) -> Result<Self::Value, E> {
        if value.len() > self.0 {
            return Err(E::custom("key export string exceeds limit"));
        }
        Ok(Zeroizing::new(value.to_owned()))
    }

    fn visit_string<E: Error>(self, value: String) -> Result<Self::Value, E> {
        let value = Zeroizing::new(value);
        if value.len() > self.0 {
            return Err(E::custom("key export string exceeds limit"));
        }
        Ok(value)
    }
}
