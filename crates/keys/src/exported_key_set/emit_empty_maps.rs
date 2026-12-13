// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use serde::{
    ser::{Error, Impossible, SerializeMap, SerializeStruct},
    Serialize, Serializer,
};

/// Keep empty maps in the legacy JSON output. The generated struct still
/// supplies the field names, order, and serialization of populated maps.
pub(super) struct EmitEmptyMaps<S> {
    serializer: S,
    missing: usize,
}

const KEY_EXPORT_MAP_FIELDS: usize = 2;

impl<S> EmitEmptyMaps<S> {
    pub(super) fn new(serializer: S, missing: usize) -> Self {
        Self {
            serializer,
            missing,
        }
    }
}

macro_rules! reject_value_forms {
    ($($method:ident($($argument:ident: $argument_type:ty),*);)*) => {
        $(
            fn $method(self $(, $argument: $argument_type)*) -> Result<Self::Ok, Self::Error> {
                $(let _ = $argument;)*
                Err(Self::Error::custom("expected the generated key export struct"))
            }
        )*
    };
}

impl<S: Serializer> Serializer for EmitEmptyMaps<S> {
    type Ok = S::Ok;
    type Error = S::Error;
    type SerializeSeq = Impossible<S::Ok, S::Error>;
    type SerializeTuple = Impossible<S::Ok, S::Error>;
    type SerializeTupleStruct = Impossible<S::Ok, S::Error>;
    type SerializeTupleVariant = Impossible<S::Ok, S::Error>;
    type SerializeMap = Impossible<S::Ok, S::Error>;
    type SerializeStruct = StructWithEmptyMaps<S::SerializeStruct>;
    type SerializeStructVariant = Impossible<S::Ok, S::Error>;

    fn serialize_struct(
        self,
        name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        let len = len
            .checked_add(self.missing)
            .filter(|len| *len == KEY_EXPORT_MAP_FIELDS)
            .ok_or_else(|| Self::Error::custom("unexpected key export field count"))?;
        self.serializer
            .serialize_struct(name, len)
            .map(|serializer| StructWithEmptyMaps {
                serializer,
                remaining: self.missing,
            })
    }

    reject_value_forms! {
        serialize_bool(value: bool);
        serialize_i8(value: i8);
        serialize_i16(value: i16);
        serialize_i32(value: i32);
        serialize_i64(value: i64);
        serialize_u8(value: u8);
        serialize_u16(value: u16);
        serialize_u32(value: u32);
        serialize_u64(value: u64);
        serialize_f32(value: f32);
        serialize_f64(value: f64);
        serialize_char(value: char);
        serialize_str(value: &str);
        serialize_bytes(value: &[u8]);
        serialize_none();
        serialize_unit();
        serialize_unit_struct(name: &'static str);
        serialize_unit_variant(name: &'static str, index: u32, variant: &'static str);
    }

    fn serialize_some<T: ?Sized + Serialize>(self, _: &T) -> Result<Self::Ok, Self::Error> {
        Err(Self::Error::custom(
            "expected the generated key export struct",
        ))
    }

    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        _: &T,
    ) -> Result<Self::Ok, Self::Error> {
        Err(Self::Error::custom(
            "expected the generated key export struct",
        ))
    }

    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: &T,
    ) -> Result<Self::Ok, Self::Error> {
        Err(Self::Error::custom(
            "expected the generated key export struct",
        ))
    }

    fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
        Err(Self::Error::custom(
            "expected the generated key export struct",
        ))
    }

    fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, Self::Error> {
        Err(Self::Error::custom(
            "expected the generated key export struct",
        ))
    }

    fn serialize_tuple_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleStruct, Self::Error> {
        Err(Self::Error::custom(
            "expected the generated key export struct",
        ))
    }

    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleVariant, Self::Error> {
        Err(Self::Error::custom(
            "expected the generated key export struct",
        ))
    }

    fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
        Err(Self::Error::custom(
            "expected the generated key export struct",
        ))
    }

    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStructVariant, Self::Error> {
        Err(Self::Error::custom(
            "expected the generated key export struct",
        ))
    }
}

pub(super) struct StructWithEmptyMaps<S> {
    serializer: S,
    remaining: usize,
}

impl<S: SerializeStruct> SerializeStruct for StructWithEmptyMaps<S> {
    type Ok = S::Ok;
    type Error = S::Error;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        self.serializer.serialize_field(key, value)
    }

    fn skip_field(&mut self, key: &'static str) -> Result<(), Self::Error> {
        self.remaining = self
            .remaining
            .checked_sub(1)
            .ok_or_else(|| Self::Error::custom("unexpected omitted key export field"))?;
        self.serializer.serialize_field(key, &EmptyMap)
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        if self.remaining != 0 {
            return Err(Self::Error::custom("missing omitted key export field"));
        }
        self.serializer.end()
    }
}

struct EmptyMap;

impl Serialize for EmptyMap {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_map(Some(0))?.end()
    }
}
