// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Compatibility encodings for schema-owned TS5 lifecycle and references.

use super::GenerationError;
use super::{REGISTRATION_PACKAGE, SERDE, SERIALIZE};
use buffa::{Message, UnknownFieldData, UnknownFields};
use buffa_descriptor::generated::descriptor::FileDescriptorSet;

const SKIP_EMPTY: u32 = 51_807;
const SKIP_FALSE: u32 = 51_808;
const FLATTEN: u32 = 51_809;
const SKIP_UNSET: u32 = 51_810;
const TRANSPARENT: u32 = 51_811;
const MESSAGE_NAME: u32 = 51_812;

fn flag<M: Message>(options: &M, tag: u32) -> Result<bool, GenerationError> {
    let fields = UnknownFields::decode_from_slice(&options.encode_to_vec())
        .map_err(|_| GenerationError::UnsupportedRegistrationSchema)?;
    let mut result = None;
    for field in fields.iter().filter(|field| field.number == tag) {
        let UnknownFieldData::Varint(value) = field.data else {
            return Err(GenerationError::UnsupportedRegistrationSchema);
        };
        if value > 1 || result.replace(value == 1).is_some() {
            return Err(GenerationError::UnsupportedRegistrationSchema);
        }
    }
    Ok(result.unwrap_or(false))
}

pub(super) fn configure(
    config: buffa_build::Config,
    descriptors: &FileDescriptorSet,
) -> Result<buffa_build::Config, GenerationError> {
    let mut config = config
        .message_attribute(
            format!("{REGISTRATION_PACKAGE}.LegacyServiceRegistrationLifecycle"),
            "#[serde(rename_all = \"camelCase\")]",
        )
        .message_attribute(
            format!("{REGISTRATION_PACKAGE}.LegacyServiceReferenceIdentifier"),
            format!("{SERIALIZE} #[serde(transparent)]"),
        )
        .oneof_struct_field_attribute(
            format!("{REGISTRATION_PACKAGE}.LegacyServiceReferenceIdentifier.kind"),
            "#[serde(serialize_with = \"crate::legacy_wire_value::serialize_required\")]",
        )
        .oneof_attribute(
            format!("{REGISTRATION_PACKAGE}.LegacyServiceReferenceIdentifier.kind"),
            format!("{SERIALIZE} #[serde(untagged)]"),
        )
        .message_attribute(
            format!("{REGISTRATION_PACKAGE}.LegacyServiceReferenceIdentifiers"),
            format!("{SERDE} #[serde(transparent)]"),
        )
        .message_attribute(
            format!("{REGISTRATION_PACKAGE}.LegacyRegistrationIdentifier"),
            format!("{SERDE} #[serde(deny_unknown_fields)]"),
        )
        .field_attribute(
            format!("{REGISTRATION_PACKAGE}.LegacyRegistrationIdentifier.kind"),
            "#[serde(rename = \"type\")]",
        );
    for field in ["suspended_at", "revoked_at"] {
        config = config.field_attribute(
            format!("{REGISTRATION_PACKAGE}.LegacyServiceRegistrationLifecycle.{field}"),
            "#[serde(skip_serializing_if = \"Option::is_none\")]",
        );
    }
    // Validated lifecycles are output-only; input decoding belongs to the
    // guarded reference projections and their external-shape adapter.
    let file = descriptors
        .file
        .iter()
        .find(|file| {
            file.name.as_deref() == Some("identity/eudi/registration/legacy/v1/registration.proto")
        })
        .ok_or(GenerationError::UnsupportedRegistrationSchema)?;
    for message in &file.message_type {
        let name = message
            .name
            .as_deref()
            .ok_or(GenerationError::UnsupportedRegistrationSchema)?;
        let path = format!("{REGISTRATION_PACKAGE}.{name}");
        config = config.message_attribute(&path, SERIALIZE);
        if let Some(options) = message.options.as_option() {
            if flag(options, TRANSPARENT)? {
                config = config.message_attribute(&path, "#[serde(transparent)]");
            }
            if let Some(name) = super::generate_legacy_values::label(options, MESSAGE_NAME)? {
                config = config.message_attribute(&path, format!("#[serde(rename = {name:?})]"));
            }
        }
        for field in &message.field {
            let name = field
                .name
                .as_deref()
                .ok_or(GenerationError::UnsupportedRegistrationSchema)?;
            let json_name = field
                .json_name
                .as_deref()
                .ok_or(GenerationError::UnsupportedRegistrationSchema)?;
            let field_path = format!("{path}.{name}");
            config =
                config.field_attribute(&field_path, format!("#[serde(rename = {json_name:?})]"));
            if field.proto3_optional.unwrap_or(false) {
                config = config.field_attribute(
                    &field_path,
                    "#[serde(skip_serializing_if = \"Option::is_none\")]",
                );
            }
            if let Some(options) = field.options.as_option() {
                for (tag, attribute) in [
                    (SKIP_EMPTY, "#[serde(skip_serializing_if = \"::buffa::json_helpers::skip_if::is_empty_vec\")]"),
                    (SKIP_FALSE, "#[serde(skip_serializing_if = \"::buffa::json_helpers::skip_if::is_false\")]"),
                    (SKIP_UNSET, "#[serde(skip_serializing_if = \"::buffa::json_helpers::skip_if::is_unset_message_field\")]"),
                    (FLATTEN, "#[serde(flatten)]"),
                ] {
                    if flag(options, tag)? { config = config.field_attribute(&field_path, attribute); }
                }
            }
        }
    }
    Ok(config)
}
