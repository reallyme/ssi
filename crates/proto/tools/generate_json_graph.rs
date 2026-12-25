// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Derive the external JSON projection and borrowed decoder together. The
//! same oneof arm must retain its precision on either side of the boundary.

use super::{
    generate_json_shapes::message,
    GenerationError::{
        self, UnsupportedLegacyValueSchema as Invalid, WriteLegacyValueBindings as WriteFailure,
    },
};
use buffa_descriptor::generated::descriptor::{
    field_descriptor_proto::{Label, Type},
    FileDescriptorSet,
};
use core::fmt::Write;

const PACKAGE: &str = "identity.json.legacy.v1";

pub(super) fn project(
    files: &FileDescriptorSet,
    source: &mut String,
) -> Result<(), GenerationError> {
    let value = "LegacyJsonValue";
    let array = "LegacyJsonArray";
    let object = "LegacyJsonObject";
    let member = "LegacyJsonMember";
    let root = message(files, PACKAGE, value)?;
    let [choice] = root.oneof_decl.as_slice() else {
        return Err(Invalid);
    };
    if choice.name.as_deref() != Some("kind") || root.field.len() != 8 {
        return Err(Invalid);
    }
    for (container, tag, name, child, many) in [
        (array, 1, "values", Some(value), true),
        (object, 1, "members", Some(member), true),
        (member, 1, "name", None, false),
        (member, 2, "value", Some(value), false),
    ] {
        let record = message(files, PACKAGE, container)?;
        let field = record
            .field
            .iter()
            .find(|f| f.number == Some(tag))
            .ok_or(Invalid)?;
        let ty = if child.is_some() {
            Type::TYPE_MESSAGE
        } else {
            Type::TYPE_STRING
        };
        let label = if many {
            Label::LABEL_REPEATED
        } else {
            Label::LABEL_OPTIONAL
        };
        if record.field.len() != if many { 1 } else { 2 }
            || field.label != Some(label)
            || field.name.as_deref() != Some(name)
            || field.r#type != Some(ty)
            || field.type_name != child.map(|n| format!(".{PACKAGE}.{n}"))
            || field.oneof_index.is_some()
            || field.proto3_optional == Some(true)
        {
            return Err(Invalid);
        }
    }
    let invalid = "invalid guarded JSON object";
    let mut export = String::new();
    let mut import = String::new();
    let mut encode = String::new();
    let mut decode = String::new();
    let mut borrow = String::new();
    for (tag, stem, ty, child) in [
        (1, "null", Type::TYPE_BOOL, None),
        (2, "boolean", Type::TYPE_BOOL, None),
        (3, "signed", Type::TYPE_INT64, None),
        (4, "unsigned", Type::TYPE_UINT64, None),
        (5, "real", Type::TYPE_DOUBLE, None),
        (6, "string", Type::TYPE_STRING, None),
        (7, "array", Type::TYPE_MESSAGE, Some(array)),
        (8, "object", Type::TYPE_MESSAGE, Some(object)),
    ] {
        let field = root
            .field
            .iter()
            .find(|f| f.number == Some(tag))
            .ok_or(Invalid)?;
        if field.name.as_deref() != Some(&format!("{stem}_value"))
            || field.r#type != Some(ty)
            || field.type_name != child.map(|n| format!(".{PACKAGE}.{n}"))
            || field.oneof_index != Some(0)
            || field.label != Some(Label::LABEL_OPTIONAL)
            || field.proto3_optional == Some(true)
        {
            return Err(Invalid);
        }
        let mut chars = stem.chars();
        let arm = format!(
            "Kind::{}{}Value",
            chars.next().ok_or(Invalid)?.to_ascii_uppercase(),
            chars.as_str()
        );
        // External maps have only one numeric variant. Test unsigned first,
        // then signed, so nonnegative integers never transit through double.
        let (pattern, projection) = match ty {
            Type::TYPE_BOOL if tag == 1 => ("Null", "Value::Null"),
            Type::TYPE_BOOL => ("Bool(x)", "Value::Bool(*x)"),
            Type::TYPE_INT64 | Type::TYPE_UINT64 => ("Number(n)", "Value::Number((*x).into())"),
            Type::TYPE_DOUBLE => (
                "Number(n)",
                "serde_json::Number::from_f64(*x).map_or(Value::Null,Value::Number)",
            ),
            Type::TYPE_STRING => ("String(x)", "Value::String(x.as_str().to_owned())"),
            Type::TYPE_MESSAGE if child == Some(array) => (
                "Array(items)",
                "Value::Array(x.values.iter().map(Self::to_json_value).collect())",
            ),
            Type::TYPE_MESSAGE if child == Some(object) => ("Object(items)", "export_object(x)"),
            _ => return Err(Invalid),
        };
        if tag == 1 {
            writeln!(export, "None|Some({arm}(_))=>{projection},").map_err(|_| WriteFailure)?;
        } else {
            writeln!(export, "Some({arm}(x))=>{projection},").map_err(|_| WriteFailure)?;
        }
        let input=match ty {
            Type::TYPE_BOOL if tag==1=>"true",
            Type::TYPE_BOOL=>"*x",
            Type::TYPE_STRING=>"x.clone().into()",
            Type::TYPE_MESSAGE if child==Some(array)=>"Box::new(LegacyJsonArray::default().with_values(items.iter().map(Self::from_json_value).collect::<Vec<_>>()))",
            Type::TYPE_MESSAGE if child==Some(object)=>"Box::new(LegacyJsonObject::default().with_members(items.iter().map(|(key,item)|LegacyJsonMember::default().with_name(key.clone()).with_value(Self::from_json_value(item))).collect::<Vec<_>>()))",
            Type::TYPE_DOUBLE|Type::TYPE_INT64|Type::TYPE_UINT64=>"",
            _=>return Err(Invalid),
        };
        if !input.is_empty() {
            writeln!(import, "Value::{pattern}=>{arm}({input}),").map_err(|_| WriteFailure)?;
        }
        let scalar = match ty {
            Type::TYPE_BOOL if tag == 1 => {
                writeln!(encode, "None|Some({arm}(_))=>s.serialize_unit(),")
                    .map_err(|_| WriteFailure)?;
                writeln!(borrow, "None|Some({arm}(_))=>v.visit_unit(),")
                    .map_err(|_| WriteFailure)?;
                writeln!(decode,"fn visit_unit<E:de::Error>(self)->Result<Self::Value,E>{{Ok({value}::default().with_kind({arm}(true)))}}").map_err(|_|WriteFailure)?;
                continue;
            }
            Type::TYPE_BOOL => "bool",
            Type::TYPE_INT64 => "i64",
            Type::TYPE_UINT64 => "u64",
            Type::TYPE_DOUBLE => "f64",
            Type::TYPE_STRING => {
                writeln!(encode, "Some({arm}(x))=>s.serialize_str(x.as_ref()),")
                    .map_err(|_| WriteFailure)?;
                writeln!(borrow, "Some({arm}(x))=>v.visit_borrowed_str(x.as_ref()),")
                    .map_err(|_| WriteFailure)?;
                for (kind, ty) in [("str", "&str"), ("string", "String")] {
                    writeln!(decode,"fn visit_{kind}<E:de::Error>(self,x:{ty})->Result<Self::Value,E>{{Ok({value}::default().with_kind({arm}(x.into())))}}").map_err(|_|WriteFailure)?;
                }
                continue;
            }
            Type::TYPE_MESSAGE if child == Some(array) => {
                writeln!(encode, "Some({arm}(x))=>s.collect_seq(x.values.iter()),")
                    .map_err(|_| WriteFailure)?;
                writeln!(borrow,"Some({arm}(x))=>{{let mut seq=de::value::SeqDeserializer::new(x.values.iter());let result=v.visit_seq(&mut seq)?;seq.end()?;Ok(result)}},").map_err(|_|WriteFailure)?;
                writeln!(decode,"fn visit_seq<A:de::SeqAccess<'de>>(self,mut seq:A)->Result<Self::Value,A::Error>{{let mut out={array}::default();while let Some(x)=seq.next_element()?{{out.values.push(x);}}Ok({value}::default().with_kind({arm}(Box::new(out))))}}").map_err(|_|WriteFailure)?;
                continue;
            }
            Type::TYPE_MESSAGE if child == Some(object) => {
                writeln!(encode,"Some({arm}(x))=>s.collect_map(members(x).ok_or_else(||serde::ser::Error::custom({invalid:?}))?),").map_err(|_|WriteFailure)?;
                writeln!(borrow,"Some({arm}(x))=>{{let mut map=de::value::MapDeserializer::new(members(x).ok_or_else(||serde_json::Error::custom({invalid:?}))?);let result=v.visit_map(&mut map)?;map.end()?;Ok(result)}},").map_err(|_|WriteFailure)?;
                let duplicate = "duplicate JSON member";
                writeln!(decode,r#"fn visit_map<A:de::MapAccess<'de>>(self,mut map:A)->Result<Self::Value,A::Error>{{
                    let mut out={object}::default();
                    let mut seen=buffa::sensitive::Map::<GuardedJsonString,bool>::default();
                    while let Some(key)=map.next_key::<GuardedJsonString>()?{{
                        if seen.get(&key).is_some(){{return Err(de::Error::custom({duplicate:?}));}}
                        seen.insert(key.clone(),true);
                        let child=map.next_value::<{value}>()?;
                        out.members.push({member}::default().with_name(key).with_value(child));
                    }}
                    Ok({value}::default().with_kind({arm}(Box::new(out))))
                }}"#).map_err(|_|WriteFailure)?;
                continue;
            }
            _ => return Err(Invalid),
        };
        writeln!(encode, "Some({arm}(x))=>s.serialize_{scalar}(*x),").map_err(|_| WriteFailure)?;
        writeln!(borrow, "Some({arm}(x))=>v.visit_{scalar}(*x),").map_err(|_| WriteFailure)?;
        let guard = if ty == Type::TYPE_DOUBLE {
            "if !x.is_finite(){return self.visit_unit();}"
        } else {
            ""
        };
        writeln!(decode,"fn visit_{scalar}<E:de::Error>(self,x:{scalar})->Result<Self::Value,E>{{{guard}Ok({value}::default().with_kind({arm}(x)))}}").map_err(|_|WriteFailure)?;
    }
    let expected = "a JSON value";
    let bad_enum = "invalid JSON enum";
    writeln!(source,r#"
    mod graph {{
        use crate::generated::legacy_json::{{__buffa::oneof::legacy_json_value::Kind,{value},{array},{member},{object}}};
        use crate::GuardedJsonString;
        use serde::{{de::{{self,Visitor,Error as _}},Deserialize,Deserializer,Serialize,Serializer}};

        use serde_json::Value;
        // Select the final borrowed entry before copying into a compatibility
        // map. Untrusted input is checked for duplicates by the JSON visitor.
        fn export_object(object:&{object})->Value{{
            let mut last:std::collections::BTreeMap<&str,&{value}>=object.entries().map(|(k,v)|(k.as_str(),v)).collect();
            object.keys().filter_map(|key|last.remove(key.as_str()).map(|v|(key.as_str().to_owned(),v.to_json_value()))).collect()
        }}
        impl {value} {{
            /// Copy an existing JSON value into guarded protobuf storage.
            #[must_use]
            pub fn from_json_value(value:&Value)->Self{{
                let kind=match value{{
                    {import}
                    Value::Number(n)=>n.as_u64().map(Kind::UnsignedValue)
                        .or_else(||n.as_i64().map(Kind::SignedValue))
                        .or_else(||n.as_f64().map(Kind::RealValue)).unwrap_or(Kind::NullValue(true)),
                }};
                Self::default().with_kind(kind)
            }}
            /// Return an owned compatibility copy. Its caller must wipe identifying data.
            #[must_use]
            pub fn to_json_value(&self)->Value{{match &self.kind{{{export}}}}}
        }}
        impl {value} {{
            /// Return the selected boolean without coercing numbers or strings.
            pub fn as_bool(&self)->Option<bool>{{
                match self.kind.as_ref()?{{Kind::BooleanValue(x)=>Some(*x),_=>None}}
            }}
            /// NumericDate conversion only. Integer claims retain their original oneof arm.
            pub fn as_f64(&self)->Option<f64>{{
                match self.kind.as_ref()?{{
                    Kind::SignedValue(x)=>serde_json::Number::from(*x).as_f64(),
                    Kind::UnsignedValue(x)=>serde_json::Number::from(*x).as_f64(),
                    Kind::RealValue(x) if x.is_finite()=>Some(*x),
                    _=>None,
                }}
            }}
            /// Distinguish explicit JSON null from a missing oneof.
            pub fn is_null(&self)->bool{{matches!(self.kind,Some(Kind::NullValue(true)))}}
            /// Check the text arm.
            pub fn is_string(&self)->bool{{self.as_str().is_some()}}
            /// Check the object arm.
            pub fn is_object(&self)->bool{{self.as_object().is_some()}}
            /// Check the array arm.
            pub fn is_array(&self)->bool{{self.as_array().is_some()}}
            /// Borrow the selected array without copying protected elements.
            pub fn as_array_mut(&mut self)->Option<&mut buffa::sensitive::List<Self>>{{
                match self.kind.as_mut()?{{Kind::ArrayValue(a)=>Some(&mut a.values),_=>None}}
            }}
            /// Borrow the selected object without introducing absent members.
            pub fn as_object_mut(&mut self)->Option<&mut {object}>{{
                match self.kind.as_mut()?{{Kind::ObjectValue(o)=>Some(o),_=>None}}
            }}
        }}
        impl From<String> for {value}{{
            fn from(text:String)->Self{{Self::default().with_kind(Kind::StringValue(text.into()))}}
        }}
        impl From<Vec<{value}>> for {value}{{
            fn from(items:Vec<Self>)->Self{{
                let mut out={array}::default();
                out.values=items.into();
                Self::default().with_kind(Kind::ArrayValue(Box::new(out)))
            }}
        }}
        impl From<{object}> for {value}{{
            fn from(object:{object})->Self{{Self::default().with_kind(Kind::ObjectValue(Box::new(object)))}}
        }}
        impl {object} {{
            /// Number of wire entries, including malformed entries pending validation.
            pub fn len(&self)->usize{{self.members.len()}}
            /// Check whether the member list is empty.
            pub fn is_empty(&self)->bool{{self.members.is_empty()}}
            /// Lookup by decoded member name.
            pub fn contains_key(&self,name:&str)->bool{{self.members.iter().any(|m|m.name.as_str()==name)}}
            /// Borrow names in received order.
            pub fn keys(&self)->impl Iterator<Item=&GuardedJsonString>{{self.members.iter().map(|m|&m.name)}}
            /// Iterate a validated object in received order.
            pub fn entries(&self)->impl ExactSizeIterator<Item=(&GuardedJsonString,&{value})>{{
                self.members.iter().map(|m|(&m.name,&*m.value))
            }}
            /// Borrow the same member that an immutable lookup selects.
            pub fn get_mut(&mut self,name:&str)->Option<&mut {value}>{{
                self.members.iter_mut().rev().find(|m|m.name.as_str()==name)?.value.as_option_mut()
            }}
            /// Replace a member in place or append it, preserving the other names' order.
            pub fn insert(&mut self,name:String,value:{value})->Option<{value}>{{
                let key=GuardedJsonString::from(name);
                if let Some(m)=self.members.iter_mut().rev().find(|m|m.name==key){{
                    let old=m.value.take();
                    m.value=buffa::MessageField::some(value);
                    return old;
                }}
                self.members.push({member}::default().with_name(key).with_value(value));
                None
            }}
            /// Remove a validated member and wipe the discarded name.
            pub fn remove(&mut self,name:&str)->Option<{value}>{{
                let index=self.members.iter().rposition(|m|m.name.as_str()==name)?;
                let mut removed=None;
                let entries=core::mem::take(&mut self.members);
                for (i,mut m) in entries.into_iter().enumerate(){{
                    if i==index {{removed=m.value.take();}}else{{self.members.push(m);}}
                }}
                removed
            }}
        }}
        fn members(object:&{object})->Option<impl ExactSizeIterator<Item=(&str,&{value})>> {{
            let mut seen=std::collections::BTreeSet::new();
            for member in &object.members {{
                if !seen.insert(member.name.as_str()) || member.value.as_option().is_none() {{return None;}}
            }}
            Some(object.members.iter().map(|m|(m.name.as_str(),&*m.value)))
        }}
        impl Serialize for {value} {{
            fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error>{{match &self.kind{{{encode}}}}}
        }}
        struct Json;
        impl<'de> Visitor<'de> for Json {{
            type Value={value};
            fn expecting(&self,f:&mut core::fmt::Formatter<'_>)->core::fmt::Result{{f.write_str({expected:?})}}
            fn visit_none<E:de::Error>(self)->Result<Self::Value,E>{{self.visit_unit()}}
            fn visit_some<D:Deserializer<'de>>(self,d:D)->Result<Self::Value,D::Error>{{Self::Value::deserialize(d)}}
            {decode}
        }}
        impl<'de> Deserialize<'de> for {value} {{
            fn deserialize<D:Deserializer<'de>>(d:D)->Result<Self,D::Error>{{d.deserialize_any(Json)}}
        }}
        impl<'de> de::IntoDeserializer<'de,serde_json::Error> for &'de {value} {{
            type Deserializer=Self;
            fn into_deserializer(self)->Self{{self}}
        }}
        impl<'de> Deserializer<'de> for &'de {value} {{
            type Error=serde_json::Error;
            fn deserialize_any<V:Visitor<'de>>(self,v:V)->Result<V::Value,Self::Error>{{match &self.kind{{{borrow}}}}}
            fn deserialize_option<V:Visitor<'de>>(self,v:V)->Result<V::Value,Self::Error>{{
                if matches!(&self.kind,None|Some(Kind::NullValue(_))){{v.visit_none()}}else{{v.visit_some(self)}}
            }}
            fn deserialize_newtype_struct<V:Visitor<'de>>(self,_:&'static str,v:V)->Result<V::Value,Self::Error>{{v.visit_newtype_struct(self)}}
            fn deserialize_enum<V:Visitor<'de>>(self,name:&'static str,variants:&'static [&'static str],v:V)->Result<V::Value,Self::Error>{{
                match &self.kind {{
                    Some(Kind::StringValue(x))=>v.visit_enum(de::value::BorrowedStrDeserializer::<Self::Error>::new(x.as_ref())),
                    Some(Kind::ObjectValue(x)) if x.members.len()==1=>{{
                        let entries=members(x).ok_or_else(||serde_json::Error::custom({invalid:?}))?;
                        de::value::MapAccessDeserializer::new(de::value::MapDeserializer::new(entries)).deserialize_enum(name,variants,v)
                    }}
                    _=>Err(de::Error::custom({bad_enum:?})),
                }}
            }}
            fn deserialize_ignored_any<V:Visitor<'de>>(self,v:V)->Result<V::Value,Self::Error>{{v.visit_unit()}}
            serde::forward_to_deserialize_any!{{bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf unit unit_struct seq tuple tuple_struct map struct identifier}}
        }}
    }}
    "#).map_err(|_|WriteFailure)
}
