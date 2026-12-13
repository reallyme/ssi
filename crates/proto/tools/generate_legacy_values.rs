// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Generate legacy spellings from typed protobuf options without a Rust label registry.

use core::fmt::Write;
use std::{collections::BTreeSet, path::Path};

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

pub(super) fn write_bindings(
    descriptors: &FileDescriptorSet,
    output: &Path,
) -> Result<(), GenerationError> {
    let mut source =
        String::from("// Generated from protobuf legacy_json_name options. DO NOT EDIT.\n");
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
            writeln!(source, "\nimpl crate::legacy_wire_value::LegacyWireValue for {ty} {{\n    const TYPE_NAME: &'static str = {type_name:?};\n    const NAMES: &'static [&'static str] = &[{names}];\n    const LABELS: &'static [(Self, &'static str, u32)] = &[")
                .map_err(|_| GenerationError::WriteLegacyValueBindings)?;
            for (variant, label, index) in &values {
                writeln!(source, "        (Self::{variant}, {label:?}, {index}),")
                    .map_err(|_| GenerationError::WriteLegacyValueBindings)?;
            }
            source.push_str("    ];\n}\n");
            writeln!(source, "impl {ty} {{")
                .map_err(|_| GenerationError::WriteLegacyValueBindings)?;
            for (variant, label, index) in &values {
                writeln!(source, "    /// Established legacy JSON spelling declared by the schema.\n    pub const {variant}_JSON_NAME: &'static str = {label:?};\n    /// Stable unit-variant ordinal of the legacy Serde projection.\n    pub const {variant}_SERDE_INDEX: u32 = {index};")
                    .map_err(|_| GenerationError::WriteLegacyValueBindings)?;
            }
            source.push_str("    /// Resolve an exact legacy label without allocating or accepting unknown values.\n    pub fn from_legacy_json_name(value: &str) -> Option<Self> { crate::legacy_wire_value::parse(value) }\n    /// Borrow the legacy spelling of a supported enum value.\n    pub fn legacy_json_name(self) -> Option<&'static str> { crate::legacy_wire_value::name(self) }\n    /// Serialize through the schema's legacy JSON projection.\n    pub fn serialize_legacy<S: ::serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> { crate::legacy_wire_value::serialize(self, serializer) }\n    /// Decode the established enum admission shape without retaining untrusted labels.\n    pub fn deserialize_legacy<'de, D: ::serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> { crate::legacy_wire_value::deserialize(deserializer) }\n}\n");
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
    std::fs::write(output, source).map_err(|_| GenerationError::WriteLegacyValueBindings)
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
