// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Retain ETSI JSON spelling from the authoritative header schema.

use buffa_descriptor::generated::descriptor::FileDescriptorSet;

use super::{GenerationError, JADES_PACKAGE, SERDE};

pub(super) fn configure(
    mut config: buffa_build::Config,
    descriptors: &FileDescriptorSet,
) -> Result<buffa_build::Config, GenerationError> {
    for name in [
        "LegacyJadesProtectedHeader",
        "LegacyJadesDigestReference",
        "LegacyTypedCertificateHeader",
    ] {
        config = config.message_attribute(format!("{JADES_PACKAGE}.{name}"), SERDE);
    }
    config = config.message_attribute(
        format!("{JADES_PACKAGE}.LegacyJadesDigestReference"),
        "#[serde(deny_unknown_fields)]",
    );
    config = config.field_attribute(
        format!("{JADES_PACKAGE}.LegacyTypedCertificateHeader.x5c"),
        "#[serde(default)]",
    );
    for name in [
        "LegacyJadesCertificateList",
        "LegacyJadesDigestReferenceList",
    ] {
        config = config.message_attribute(
            format!("{JADES_PACKAGE}.{name}"),
            format!("{SERDE} #[serde(transparent)]"),
        );
    }
    let schema = descriptors
        .file
        .iter()
        .find(|file| file.name.as_deref() == Some("identity/trust/jades/legacy/v1/header.proto"))
        .ok_or(GenerationError::UnsupportedJadesSchema)?;
    for message in &schema.message_type {
        let name = message
            .name
            .as_deref()
            .ok_or(GenerationError::UnsupportedJadesSchema)?;
        for field in &message.field {
            let field_name = field
                .name
                .as_deref()
                .ok_or(GenerationError::UnsupportedJadesSchema)?;
            let json_name = field
                .json_name
                .as_deref()
                .ok_or(GenerationError::UnsupportedJadesSchema)?;
            config = config.field_attribute(
                format!("{JADES_PACKAGE}.{name}.{field_name}"),
                format!("#[serde(rename = {json_name:?})]"),
            );
            if name == "LegacyJadesProtectedHeader" {
                let adapter = if matches!(field_name, "x5c" | "x5t_o" | "sig_x5ts") {
                    "crate::legacy_present::deserialize_message"
                } else {
                    "crate::legacy_present::deserialize_option"
                };
                config = config.field_attribute(
                    format!("{JADES_PACKAGE}.{name}.{field_name}"),
                    format!("#[serde(default, deserialize_with = {adapter:?})]"),
                );
            }
        }
    }
    Ok(config)
}
