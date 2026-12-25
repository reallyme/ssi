// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Generate legacy spellings from typed protobuf options without a Rust label registry.

use core::fmt::Write;
use std::collections::BTreeSet;

use buffa::{Enumeration, Message, UnknownFieldData, UnknownFields};
use buffa_descriptor::generated::descriptor::FileDescriptorSet;

use super::GenerationError;

const JSON_NAME_OPTION: u32 = 51_800;
const SERDE_NAME_OPTION: u32 = 51_802;
const SERDE_INDEX_OPTION: u32 = 51_803;
const ENUM_DOMAIN_OPTION: u32 = 51_801;
const SERDE_ENUM_OPTION: u32 = 51_805;
const SERDE_MAX_ENTRIES_OPTION: u32 = 51_806;
const MAX_SCHEMA_ENUM_LIST_ENTRIES: u64 = 1024;
const CRYPTO_ALGORITHM_OPTION: u32 = 51_804;

fn crypto_algorithm<M: Message>(options: &M) -> Result<Option<String>, GenerationError> {
    use reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::{
        __buffa::oneof::crypto_algorithm_identifier::Algorithm, CryptoAlgorithmIdentifier,
    };
    let fields = UnknownFields::decode_from_slice(&options.encode_to_vec())
        .map_err(|_| GenerationError::UnsupportedLegacyValueSchema)?;
    let mut result = None;
    for field in fields
        .iter()
        .filter(|field| field.number == CRYPTO_ALGORITHM_OPTION)
    {
        let UnknownFieldData::LengthDelimited(bytes) = &field.data else {
            return Err(GenerationError::UnsupportedLegacyValueSchema);
        };
        if result.is_some() {
            return Err(GenerationError::UnsupportedLegacyValueSchema);
        }
        let value = CryptoAlgorithmIdentifier::decode_from_slice(bytes)
            .map_err(|_| GenerationError::UnsupportedLegacyValueSchema)?;
        let (family, name, enum_type) = match value.algorithm {
            Some(Algorithm::Signature(value)) => (
                "Signature",
                value
                    .as_known()
                    .filter(|value| value.to_i32() != 0)
                    .map(|value| value.proto_name()),
                "SignatureAlgorithm",
            ),
            Some(Algorithm::KeyAgreement(value)) => (
                "KeyAgreement",
                value
                    .as_known()
                    .filter(|value| value.to_i32() != 0)
                    .map(|value| value.proto_name()),
                "KeyAgreementAlgorithm",
            ),
            Some(Algorithm::Kem(value)) => (
                "Kem",
                value
                    .as_known()
                    .filter(|value| value.to_i32() != 0)
                    .map(|value| value.proto_name()),
                "KemAlgorithm",
            ),
            _ => return Err(GenerationError::UnsupportedLegacyValueSchema),
        };
        let name = name.ok_or(GenerationError::UnsupportedLegacyValueSchema)?;
        let root = "::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1";
        result = Some(format!("{root}::CryptoAlgorithmIdentifier {{ algorithm: Some({root}::__buffa::oneof::crypto_algorithm_identifier::Algorithm::{family}({root}::{enum_type}::{name}.into())) }}"));
    }
    Ok(result)
}

pub(super) fn label<M: Message>(
    options: &M,
    number: u32,
) -> Result<Option<String>, GenerationError> {
    let fields = UnknownFields::decode_from_slice(&options.encode_to_vec())
        .map_err(|_| GenerationError::UnsupportedLegacyValueSchema)?;
    let mut found = None;
    for field in fields.iter().filter(|field| field.number == number) {
        let UnknownFieldData::LengthDelimited(bytes) = &field.data else {
            return Err(GenerationError::UnsupportedLegacyValueSchema);
        };
        if found.is_some() || bytes.is_empty() || bytes.len() > 256 {
            return Err(GenerationError::UnsupportedLegacyValueSchema);
        }
        found = Some(
            String::from_utf8(bytes.clone())
                .map_err(|_| GenerationError::UnsupportedLegacyValueSchema)?,
        );
    }
    Ok(found)
}

fn ordinal<M: Message>(options: &M) -> Result<u32, GenerationError> {
    let fields = UnknownFields::decode_from_slice(&options.encode_to_vec())
        .map_err(|_| GenerationError::UnsupportedLegacyValueSchema)?;
    let mut found = None;
    for field in fields
        .iter()
        .filter(|field| field.number == SERDE_INDEX_OPTION)
    {
        let UnknownFieldData::Varint(value) = field.data else {
            return Err(GenerationError::UnsupportedLegacyValueSchema);
        };
        if found.is_some() {
            return Err(GenerationError::UnsupportedLegacyValueSchema);
        }
        found =
            Some(u32::try_from(value).map_err(|_| GenerationError::UnsupportedLegacyValueSchema)?);
    }
    found.ok_or(GenerationError::UnsupportedLegacyValueSchema)
}

fn owner(package: &str) -> String {
    let legacy = match package {
        "identity.did.validation.legacy.v1" => Some("legacy_did_validation"),
        "identity.trust.revocation.legacy.v1" => Some("legacy_revocation"),
        "identity.did.attestation.legacy.v1" => Some("legacy_did_attestation"),
        "identity.credential.legacy.v1" => Some("legacy_credential"),
        "identity.oauth.legacy.v1" => Some("legacy_oauth"),
        "identity.status.legacy.v1" => Some("legacy_token_status"),
        "identity.eudi.registration.legacy.v1" => Some("legacy_registration"),
        "identity.presentation.policy.legacy.v1" => Some("legacy_disclosure_policy"),
        _ => None,
    };
    legacy.map_or_else(
        || format!("crate::generated::proto::{}", package.replace('.', "::")),
        |module| format!("crate::generated::{module}"),
    )
}

pub(super) fn bindings(descriptors: &FileDescriptorSet) -> Result<String, GenerationError> {
    let mut source = String::from(
        "// Generated by protoc-gen-ssi from protobuf legacy_json_name options. DO NOT EDIT.\n",
    );
    enum_adapters(&mut source)?;
    for file in descriptors.file.iter().filter(|file| {
        file.name
            .as_deref()
            .is_some_and(|name| name.starts_with("identity/"))
    }) {
        let package = file
            .package
            .as_deref()
            .ok_or(GenerationError::UnsupportedLegacyValueSchema)?;
        for enumeration in &file.enum_type {
            let name = enumeration
                .name
                .as_deref()
                .ok_or(GenerationError::UnsupportedLegacyValueSchema)?;
            let mut values = Vec::new();
            let mut unique_labels = BTreeSet::new();
            let mut unique_indices = BTreeSet::new();
            let mut crypto = Vec::new();
            let mut unique_crypto = BTreeSet::new();
            for value in &enumeration.value {
                let Some(options) = value.options.as_option() else {
                    continue;
                };
                let Some(label) = label(options, JSON_NAME_OPTION)? else {
                    continue;
                };
                if !unique_labels.insert(label.clone()) {
                    return Err(GenerationError::UnsupportedLegacyValueSchema);
                }
                let variant = value
                    .name
                    .as_deref()
                    .ok_or(GenerationError::UnsupportedLegacyValueSchema)?;
                let index = ordinal(options)?;
                if !unique_indices.insert(index) {
                    return Err(GenerationError::UnsupportedLegacyValueSchema);
                }
                values.push((variant, label, index));
                if let Some(identifier) = crypto_algorithm(options)? {
                    if !unique_crypto.insert(identifier.clone()) {
                        return Err(GenerationError::UnsupportedLegacyValueSchema);
                    }
                    crypto.push((variant, identifier));
                }
            }
            if values.is_empty() {
                continue;
            }
            if !crypto.is_empty() && crypto.len() != values.len() {
                return Err(GenerationError::UnsupportedLegacyValueSchema);
            }
            let names = values
                .iter()
                .map(|(_, text, _)| format!("{text:?}"))
                .collect::<Vec<_>>()
                .join(", ");
            let type_name =
                label(&*enumeration.options, SERDE_NAME_OPTION)?.unwrap_or_else(|| name.to_owned());
            let ty = format!("{}::{name}", owner(package));
            writeln!(source, "\nimpl crate::legacy_wire_value::LegacyWireValue for {ty} {{\n    const TYPE_NAME: &'static str = {type_name:?};\n    const NAMES: &'static [&'static str] = &[{names}];\n    fn by_label(text:&str)->Option<Self>{{match text{{")
                .map_err(|_| GenerationError::WriteLegacyValueBindings)?;
            for (variant, label, _) in &values {
                writeln!(source, "{label:?}=>Some(Self::{variant}),")
                    .map_err(|_| GenerationError::WriteLegacyValueBindings)?;
            }
            source.push_str("_=>None,}} fn by_index(index:u32)->Option<Self>{match index{");
            for (variant, _, index) in &values {
                writeln!(source, "{index}=>Some(Self::{variant}),")
                    .map_err(|_| GenerationError::WriteLegacyValueBindings)?;
            }
            source
                .push_str("_=>None,}} fn projection(self)->Option<(&'static str,u32)>{match self{");
            for (variant, label, index) in &values {
                writeln!(source, "Self::{variant}=>Some(({label:?},{index})),")
                    .map_err(|_| GenerationError::WriteLegacyValueBindings)?;
            }
            if values.len() != enumeration.value.len() {
                source.push_str("_=>None,");
            }
            source.push_str("}}}\n");
            writeln!(source, "impl {ty} {{")
                .map_err(|_| GenerationError::WriteLegacyValueBindings)?;
            for (variant, label, index) in &values {
                writeln!(source, "    /// Established legacy JSON spelling declared by the schema.\n    pub const {variant}_JSON_NAME: &'static str = {label:?};\n    /// Stable unit-variant ordinal of the legacy Serde projection.\n    pub const {variant}_SERDE_INDEX: u32 = {index};")
                    .map_err(|_| GenerationError::WriteLegacyValueBindings)?;
            }
            source.push_str("    /// Resolve an exact legacy label without allocating or accepting unknown values.\n    pub fn from_legacy_json_name(value: &str) -> Option<Self> { <Self as LegacyWireValue>::by_label(value) }\n    /// Borrow the legacy spelling of a supported enum value.\n    pub fn legacy_json_name(self) -> Option<&'static str> { self.projection().map(|(name,_)|name) }\n    /// Serialize through the schema's legacy JSON projection.\n    pub fn serialize_legacy<S: ::serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> { crate::legacy_wire_value::serialize(self, serializer) }\n    /// Decode the established enum admission shape without retaining untrusted labels.\n    pub fn deserialize_legacy<'de, D: ::serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> { crate::legacy_wire_value::deserialize(deserializer) }\n}\n");
            if !crypto.is_empty() {
                let root = "::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::CryptoAlgorithmIdentifier";
                writeln!(source, "impl {ty} {{\n    /// Canonical cryptographic identity declared by this label's schema option.\n    pub fn crypto_algorithm_identifier(self) -> Option<{root}> {{ match self {{")
                    .map_err(|_| GenerationError::WriteLegacyValueBindings)?;
                for (variant, identifier) in &crypto {
                    writeln!(source, "Self::{variant} => Some({identifier}),")
                        .map_err(|_| GenerationError::WriteLegacyValueBindings)?;
                }
                writeln!(source, "_ => None, }} }}\n    /// Resolve only schema-declared legacy labels for a canonical identity.\n    pub fn from_crypto_algorithm_identifier(value: &{root}) -> Option<Self> {{")
                    .map_err(|_| GenerationError::WriteLegacyValueBindings)?;
                for (variant, identifier) in &crypto {
                    writeln!(
                        source,
                        "if value == &({identifier}) {{ return Some(Self::{variant}); }}"
                    )
                    .map_err(|_| GenerationError::WriteLegacyValueBindings)?;
                }
                source.push_str("None\n}\n}\n");
            }
        }
    }
    Ok(source)
}

/// Field options own the enum projection, including its bounded list policy.
pub(super) fn configure_fields(
    mut config: buffa_build::Config,
    descriptors: &FileDescriptorSet,
) -> Result<buffa_build::Config, GenerationError> {
    fn number<M: Message>(options: &M, tag: u32) -> Result<Option<u64>, GenerationError> {
        let fields = UnknownFields::decode_from_slice(&options.encode_to_vec())
            .map_err(|_| GenerationError::UnsupportedLegacyValueSchema)?;
        let mut result = None;
        for field in fields.iter().filter(|field| field.number == tag) {
            let UnknownFieldData::Varint(value) = field.data else {
                return Err(GenerationError::UnsupportedLegacyValueSchema);
            };
            if result.replace(value).is_some() {
                return Err(GenerationError::UnsupportedLegacyValueSchema);
            }
        }
        Ok(result)
    }
    fn visit(
        mut config: buffa_build::Config,
        prefix: &str,
        message: &buffa_descriptor::generated::descriptor::DescriptorProto,
        descriptors: &FileDescriptorSet,
    ) -> Result<buffa_build::Config, GenerationError> {
        let name = message
            .name
            .as_deref()
            .ok_or(GenerationError::UnsupportedLegacyValueSchema)?;
        let full = format!("{prefix}.{name}");
        for field in &message.field {
            let Some(options) = field.options.as_option() else {
                continue;
            };
            if number(options, SERDE_ENUM_OPTION)? != Some(1) {
                continue;
            }
            use buffa_descriptor::generated::descriptor::field_descriptor_proto::Type;
            let typed = field.r#type == Some(Type::TYPE_ENUM);
            let domain = match field.r#type {
                Some(Type::TYPE_STRING) => label(options, ENUM_DOMAIN_OPTION)?,
                Some(Type::TYPE_ENUM) => field
                    .type_name
                    .as_deref()
                    .map(|name| name.trim_start_matches('.').to_owned()),
                _ => None,
            }
            .ok_or(GenerationError::UnsupportedLegacyValueSchema)?;
            let (package, enumeration) = domain
                .rsplit_once('.')
                .ok_or(GenerationError::UnsupportedLegacyValueSchema)?;
            if !descriptors.file.iter().any(|file| {
                file.package.as_deref() == Some(package)
                    && file
                        .enum_type
                        .iter()
                        .any(|value| value.name.as_deref() == Some(enumeration))
            }) {
                return Err(GenerationError::UnsupportedLegacyValueSchema);
            }
            let ty = format!("{}::{enumeration}", owner(package));
            let field_name = field
                .name
                .as_deref()
                .ok_or(GenerationError::UnsupportedLegacyValueSchema)?;
            let repeated = field.label == Some(buffa_descriptor::generated::descriptor::field_descriptor_proto::Label::LABEL_REPEATED);
            let attribute = if repeated {
                let limit = number(options, SERDE_MAX_ENTRIES_OPTION)?
                    .filter(|limit| *limit > 0 && *limit <= MAX_SCHEMA_ENUM_LIST_ENTRIES)
                    .ok_or(GenerationError::UnsupportedLegacyValueSchema)?;
                if typed {
                    format!("#[serde(serialize_with = \"crate::legacy_wire_value::serialize_enum_many::<{ty}, _, {limit}>\")]")
                } else {
                    format!("#[serde(serialize_with = \"crate::legacy_wire_value::serialize_many_bound::<{ty}, _, {limit}>\", deserialize_with = \"crate::legacy_wire_value::deserialize_many_bound::<{ty}, _, {limit}>\")]")
                }
            } else if typed {
                format!("#[serde(serialize_with = \"crate::legacy_wire_value::serialize_enum::<{ty}, _>\")]")
            } else {
                format!("#[serde(serialize_with = \"crate::legacy_wire_value::serialize_bound::<{ty}, _>\", deserialize_with = \"crate::legacy_wire_value::deserialize_bound::<{ty}, _>\")]")
            };
            config = config.field_attribute(format!(".{full}.{field_name}"), attribute);
        }
        for nested in &message.nested_type {
            config = visit(config, &full, nested, descriptors)?;
        }
        Ok(config)
    }
    for file in descriptors.file.iter().filter(|file| {
        file.name
            .as_deref()
            .is_some_and(|name| name.starts_with("identity/"))
    }) {
        let package = file
            .package
            .as_deref()
            .ok_or(GenerationError::UnsupportedLegacyValueSchema)?;
        for message in &file.message_type {
            config = visit(config, package, message, descriptors)?;
        }
    }
    Ok(config)
}

// The wire enum numbers are not the historical Serde ordinals. Emit a
// separate dispatch table so holes stay unassigned, even for binary callers.
fn enum_adapters(source: &mut String) -> Result<(), GenerationError> {
    source.push_str(r#"
    use super::{LegacyValueErrorReason as Failure,LegacyWireValue};
    use core::marker::PhantomData;
    use serde::{Deserialize,Deserializer,Serialize,Serializer,de::{self,VariantAccess},ser::SerializeSeq};

    struct Label<E>(E);
    impl<E:LegacyWireValue> Serialize for Label<E>{
        fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error>{
            let (text,index)=self.0.projection().ok_or_else(||serde::ser::Error::custom(Failure::Unsupported))?;
            s.serialize_unit_variant(E::TYPE_NAME,index,text)
        }
    }
    struct Identifier<E>(E);
    impl<'de,E:LegacyWireValue> Deserialize<'de> for Identifier<E>{
        fn deserialize<D:Deserializer<'de>>(d:D)->Result<Self,D::Error>{
            struct Key<E>(PhantomData<E>);
            impl<'de,E:LegacyWireValue> de::Visitor<'de> for Key<E>{
                type Value=Identifier<E>;
                fn expecting(&self,f:&mut core::fmt::Formatter<'_>)->core::fmt::Result{f.write_str(E::TYPE_NAME)}
                fn visit_str<A:de::Error>(self,s:&str)->Result<Self::Value,A>{
                    E::by_label(s).map(Identifier).ok_or_else(||A::custom(Failure::Unsupported))
                }
                fn visit_bytes<A:de::Error>(self,s:&[u8])->Result<Self::Value,A>{
                    self.visit_str(core::str::from_utf8(s).map_err(|_|A::custom(Failure::Unsupported))?)
                }
                fn visit_u64<A:de::Error>(self,index:u64)->Result<Self::Value,A>{
                    u32::try_from(index).ok().and_then(E::by_index).map(Identifier).ok_or_else(||A::custom(Failure::Unsupported))
                }
            }
            d.deserialize_identifier(Key(PhantomData))
        }
    }
    impl<'de,E:LegacyWireValue> Deserialize<'de> for Label<E>{
        fn deserialize<D:Deserializer<'de>>(d:D)->Result<Self,D::Error>{
            struct Unit<E>(PhantomData<E>);
            impl<'de,E:LegacyWireValue> de::Visitor<'de> for Unit<E>{
                type Value=Label<E>;
                fn expecting(&self,f:&mut core::fmt::Formatter<'_>)->core::fmt::Result{f.write_str(E::TYPE_NAME)}
                fn visit_enum<A:de::EnumAccess<'de>>(self,a:A)->Result<Self::Value,A::Error>{
                    let (Identifier(value),body)=a.variant::<Identifier<E>>()?;
                    body.unit_variant()?;
                    Ok(Label(value))
                }
            }
            d.deserialize_enum(E::TYPE_NAME,E::NAMES,Unit(PhantomData)).map_err(|_|de::Error::custom(Failure::Unsupported))
        }
    }

    pub(crate) fn serialize<E:LegacyWireValue,S:Serializer>(value:&E,s:S)->Result<S::Ok,S::Error>{
        Label(*value).serialize(s)
    }
    pub(crate) fn deserialize<'de,E:LegacyWireValue,D:Deserializer<'de>>(d:D)->Result<E,D::Error>{
        Label::<E>::deserialize(d).map(|v|v.0)
    }
    pub(crate) fn deserialize_bound<'de,E:LegacyWireValue,D:Deserializer<'de>>(d:D)->Result<crate::GuardedJsonString,D::Error>{
        deserialize::<E,_>(d)?.projection().map(|(name,_)|name.into()).ok_or_else(||de::Error::custom(Failure::Unsupported))
    }
    pub(crate) fn deserialize_many_bound<'de,E:LegacyWireValue,D:Deserializer<'de>,const LIMIT:usize>(d:D)->Result<buffa::sensitive::List<crate::GuardedJsonString>,D::Error>{
        struct Many<E,const N:usize>(PhantomData<E>);
        impl<'de,E:LegacyWireValue,const N:usize> de::Visitor<'de> for Many<E,N>{
            type Value=buffa::sensitive::List<crate::GuardedJsonString>;
            fn expecting(&self,f:&mut core::fmt::Formatter<'_>)->core::fmt::Result{f.write_str(E::TYPE_NAME)}
            fn visit_seq<A:de::SeqAccess<'de>>(self,mut a:A)->Result<Self::Value,A::Error>{
                if a.size_hint().is_some_and(|n|n>N){return Err(de::Error::custom(Failure::ResourceLimit));}
                let mut result=Self::Value::default();
                while let Some(Label(item))=a.next_element::<Label<E>>()?{
                    if result.len()>=N{return Err(de::Error::custom(Failure::ResourceLimit));}
                    let (label,_)=item.projection().ok_or_else(||de::Error::custom(Failure::Unsupported))?;
                    result.push(label.into());
                }
                Ok(result)
            }
        }
        d.deserialize_seq(Many::<E,LIMIT>(PhantomData))
    }
    pub(crate) fn serialize_required<T:Serialize,S:Serializer>(value:&Option<T>,s:S)->Result<S::Ok,S::Error>{
        value.as_ref().ok_or_else(||serde::ser::Error::custom(Failure::Unsupported))?.serialize(s)
    }
    "#);
    for (one, many, bounds, ty, admit) in [
        (
            "serialize_enum",
            "serialize_enum_many",
            "+buffa::Enumeration",
            "buffa::EnumValue<E>",
            "value.as_known()",
        ),
        (
            "serialize_bound",
            "serialize_many_bound",
            "",
            "crate::GuardedJsonString",
            "E::by_label(value.as_ref())",
        ),
    ] {
        writeln!(source,r#"
            pub(crate) fn {one}<E:LegacyWireValue{bounds},S:Serializer>(value:&{ty},s:S)->Result<S::Ok,S::Error>{{
                Label({admit}.ok_or_else(||serde::ser::Error::custom(Failure::Unsupported))?).serialize(s)
            }}
            pub(crate) fn {many}<E:LegacyWireValue{bounds},S:Serializer,const LIMIT:usize>(values:&[{ty}],s:S)->Result<S::Ok,S::Error>{{
                if values.len()>LIMIT{{return Err(serde::ser::Error::custom(Failure::ResourceLimit));}}
                let mut seq=s.serialize_seq(Some(values.len()))?;
                for value in values {{
                    seq.serialize_element(&Label({admit}.ok_or_else(||serde::ser::Error::custom(Failure::Unsupported))?))?;
                }}
                seq.end()
            }}
        "#).map_err(|_|GenerationError::WriteLegacyValueBindings)?;
    }
    Ok(())
}
