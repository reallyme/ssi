// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Select octet, digest and embedded-value representations once for both
//! Buffa's field attributes and the corresponding JSON projection.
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

const REGISTRATION: &str = "identity.eudi.registration.legacy.v1";
const POLICY: &str = "identity.presentation.policy.legacy.v1";

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Bytes {
    Octets,
    Sha256,
    Embedded,
    OptionalEmbedded,
}

fn fields(files: &FileDescriptorSet) -> Result<Vec<(String, Bytes)>, GenerationError> {
    use Bytes::{Embedded, Octets, OptionalEmbedded, Sha256};
    let mut result = Vec::new();
    let semantic = "LegacyWrprcSemanticClaims";
    let binding = "LegacyRegistrationBinding";
    for (package, owner, tag, expected, encoding) in [
        (POLICY, "LegacyPredicateOctets", 1, "octets", Octets),
        (
            "identity.credential.mdoc.legacy.v1",
            "Octets",
            1,
            "value",
            Octets,
        ),
        (
            "identity.credential.legacy.v1",
            "SdJwtConfirmation",
            1,
            "jwk",
            Embedded,
        ),
        (
            "identity.delivery.web.legacy.v1",
            "GoogleWalletSaveClaims",
            4,
            "payload",
            Embedded,
        ),
        (REGISTRATION, "ArtifactDigest", 1, "value", Sha256),
        (
            REGISTRATION,
            binding,
            5,
            "national_register_reference_digest",
            Sha256,
        ),
        (
            REGISTRATION,
            binding,
            6,
            "registration_snapshot_digest",
            Sha256,
        ),
        (REGISTRATION, semantic, 6, "purpose", Embedded),
        (REGISTRATION, semantic, 8, "credentials", Embedded),
        (REGISTRATION, semantic, 11, "service_description", Embedded),
        (REGISTRATION, semantic, 12, "entitlements", Embedded),
        (REGISTRATION, semantic, 13, "privacy_policy", Embedded),
        (REGISTRATION, semantic, 14, "info_uri", Embedded),
        (REGISTRATION, semantic, 15, "support_uri", Embedded),
        (
            REGISTRATION,
            semantic,
            16,
            "supervisory_authority",
            Embedded,
        ),
        (
            REGISTRATION,
            semantic,
            17,
            "provides_attestations",
            OptionalEmbedded,
        ),
        (REGISTRATION, semantic, 18, "intermediary", OptionalEmbedded),
    ] {
        let field = message(files, package, owner)?
            .field
            .iter()
            .find(|f| f.number == Some(tag))
            .ok_or(Invalid)?;
        let optional = encoding == OptionalEmbedded;
        if field.name.as_deref() != Some(expected)
            || field.r#type != Some(Type::TYPE_BYTES)
            || field.label != Some(Label::LABEL_OPTIONAL)
            || field.oneof_index.is_some() != optional
            || field.proto3_optional.unwrap_or_default() != optional
            || !field.options.debug_redact.unwrap_or_default()
        {
            return Err(Invalid);
        }
        result.push((format!(".{package}.{owner}.{expected}"), encoding));
    }
    Ok(result)
}

pub(super) fn configure(
    mut config: buffa_build::Config,
    files: &FileDescriptorSet,
) -> Result<buffa_build::Config, GenerationError> {
    for (path, encoding) in fields(files)? {
        let attr = match encoding {
            Bytes::Octets => {
                r#"#[serde(serialize_with = "crate::legacy_json_bytes::serialize_octets", deserialize_with = "crate::legacy_json_bytes::deserialize_octets")]"#
            }
            Bytes::Sha256 => {
                r#"#[serde(serialize_with = "crate::legacy_json_bytes::serialize_sha256_octets")]"#
            }
            Bytes::Embedded => {
                r#"#[serde(serialize_with = "crate::legacy_json_bytes::serialize_raw_json")]"#
            }
            Bytes::OptionalEmbedded => {
                r#"#[serde(serialize_with = "crate::legacy_json_bytes::serialize_optional_raw_json")]"#
            }
        };
        config = config.field_attribute(path, attr);
    }
    Ok(config)
}

pub(super) fn project(
    files: &FileDescriptorSet,
    source: &mut String,
) -> Result<(), GenerationError> {
    let encodings: std::collections::BTreeSet<_> = fields(files)?
        .into_iter()
        .map(|(_, encoding)| encoding)
        .collect();
    source.push_str("pub(crate) mod legacy_json_bytes { use crate::GuardedBytes; use serde::{Serialize,Deserialize,Serializer,Deserializer};\n");
    for encoding in encodings {
        match encoding{
            Bytes::Octets=>source.push_str(r#"
                pub(crate) fn serialize_octets<S:Serializer>(bytes:&GuardedBytes,s:S)->Result<S::Ok,S::Error>{s.collect_seq(bytes.as_slice())}
                pub(crate) fn deserialize_octets<'de,D:Deserializer<'de>>(d:D)->Result<GuardedBytes,D::Error>{
                    let list=buffa::sensitive::List::<u8>::deserialize(d)?;
                    Ok(GuardedBytes::from(list.to_vec()))
                }
            "#),
            Bytes::Sha256=>{
                let digest="ArtifactDigest";
                let width=32;
                let invalid="invalid SHA-256 digest length";
                writeln!(source,r#"pub(crate) fn serialize_sha256_octets<S:Serializer>(bytes:&GuardedBytes,s:S)->Result<S::Ok,S::Error>{{
                    let digest=<&[u8;{width}]>::try_from(bytes.as_slice()).map_err(|_|serde::ser::Error::custom({invalid:?}))?;
                    s.serialize_newtype_struct(<crate::generated::legacy_registration::{digest} as buffa::MessageName>::NAME,digest)
                }}"#).map_err(|_|WriteFailure)?;
            }
            Bytes::Embedded|Bytes::OptionalEmbedded=>{
                let (name,owner,body)=if encoding==Bytes::Embedded{
                    ("serialize_raw_json","GuardedBytes","let raw:&serde_json::value::RawValue=serde_json::from_slice(bytes).map_err(|_|serde::ser::Error::custom(\"invalid embedded JSON value\"))?;raw.serialize(s)")
                }else{
                    ("serialize_optional_raw_json","Option<GuardedBytes>","match bytes {Some(bytes)=>serialize_raw_json(bytes,s),None=>s.serialize_none()}")
                };
                writeln!(source,"pub(crate) fn {name}<S:Serializer>(bytes:&{owner},s:S)->Result<S::Ok,S::Error>{{{body}}}").map_err(|_|WriteFailure)?;
            }
        }
    }
    source.push_str("}\n");
    operand(files, source)
}

// Derive the externally tagged projection with a true unit variant. A
// generated bool alone cannot distinguish "None" from a false marker.
fn operand(files: &FileDescriptorSet, source: &mut String) -> Result<(), GenerationError> {
    let name = "LegacyPredicateOperand";
    let record = message(files, POLICY, name)?;
    let [oneof] = record.oneof_decl.as_slice() else {
        return Err(Invalid);
    };
    if oneof.name.as_deref() != Some("kind") || record.field.len() != 5 {
        return Err(Invalid);
    }
    let mut variants = String::new();
    let mut convert = String::new();
    let mut unit = None;
    for (tag, field_name, child) in [
        (1, "value", Some("LegacyPredicateOctets")),
        (2, "threshold", None),
        (3, "range", Some("LegacyPredicateRange")),
        (4, "set", Some("LegacyPredicateSet")),
        (5, "none", None),
    ] {
        let field = record
            .field
            .iter()
            .find(|f| f.number == Some(tag))
            .ok_or(Invalid)?;
        let ty = match child {
            Some(_) => Type::TYPE_MESSAGE,
            None if tag == 5 => Type::TYPE_BOOL,
            None => Type::TYPE_UINT64,
        };
        if field.name.as_deref() != Some(field_name)
            || field.r#type != Some(ty)
            || field.type_name != child.map(|n| format!(".{POLICY}.{n}"))
            || field.oneof_index != Some(0)
            || field.label != Some(Label::LABEL_OPTIONAL)
            || field.proto3_optional == Some(true)
        {
            return Err(Invalid);
        }
        let mut chars = field_name.chars();
        let variant = format!(
            "{}{}",
            chars.next().ok_or(Invalid)?.to_ascii_uppercase(),
            chars.as_str()
        );
        if ty == Type::TYPE_BOOL {
            writeln!(variants, "{variant},").map_err(|_| WriteFailure)?;
            writeln!(convert, "Tagged::{variant}=>Kind::{variant}(true),")
                .map_err(|_| WriteFailure)?;
            unit = Some(variant);
        } else {
            let rust = child.map_or_else(|| "u64".to_owned(), |n| format!("Box<policy::{n}>"));
            writeln!(variants, "{variant}({rust}),").map_err(|_| WriteFailure)?;
            writeln!(convert, "Tagged::{variant}(x)=>Kind::{variant}(x),")
                .map_err(|_| WriteFailure)?;
        }
    }
    let unit = unit.ok_or(Invalid)?;
    let invalid = "invalid predicate operand";
    writeln!(source,r#"pub(crate) mod legacy_policy_operand {{
        pub(crate) fn deserialize_none<'de,D:serde::Deserializer<'de>>(d:D)->Result<bool,D::Error>{{
            <() as serde::Deserialize>::deserialize(d).map(|()|true)
        }}
        use crate::generated::legacy_disclosure_policy::{{self as policy,legacy_predicate_operand::Kind}};
        #[derive(serde::Deserialize)]
        enum Tagged{{{variants}}}
        impl<'de> serde::Deserialize<'de> for policy::{name}{{
            fn deserialize<D:serde::Deserializer<'de>>(d:D)->Result<Self,D::Error>{{
                let kind=match Tagged::deserialize(d).map_err(|_|serde::de::Error::custom({invalid:?}))?{{{convert}}};
                Ok(Self::default().with_kind(kind))
            }}
        }}
        impl serde::Serialize for policy::{name}{{
            fn serialize<S:serde::Serializer>(&self,s:S)->Result<S::Ok,S::Error>{{
                match self.kind.as_ref(){{
                    Some(Kind::{unit}(true))=>s.serialize_str({unit:?}),
                    Some(Kind::{unit}(false))|None=>Err(serde::ser::Error::custom({invalid:?})),
                    Some(kind)=>kind.serialize(s)
                }}
            }}
        }}
    }}"#).map_err(|_|WriteFailure)
}
