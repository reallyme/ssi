// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Preserve existing SD-JWT JSON through descriptor-backed guarded records.

use super::{GenerationError, CREDENTIAL_PACKAGE, SD_JWT_SCHEMA, SERDE, SERIALIZE};
use buffa_descriptor::generated::descriptor::FileDescriptorSet;

pub(super) fn configure(
    config: buffa_build::Config,
    descriptors: &FileDescriptorSet,
) -> Result<buffa_build::Config, GenerationError> {
    let key_binding = ".identity.credential.legacy.v1.SdJwtKeyBindingClaims";
    let array_digest = ".identity.credential.legacy.v1.SdJwtArrayDigest";
    let confirmation = ".identity.credential.legacy.v1.SdJwtConfirmation";
    let digest_name = descriptors
        .file
        .iter()
        .filter(|file| file.name.as_deref() == Some(SD_JWT_SCHEMA))
        .flat_map(|file| &file.message_type)
        .find(|message| message.name.as_deref() == Some("SdJwtArrayDigest"))
        .and_then(|message| {
            message
                .field
                .iter()
                .find(|field| field.name.as_deref() == Some("digest"))
        })
        .and_then(|field| field.json_name.as_deref())
        .ok_or(GenerationError::UnsupportedSdJwtSchema)?;
    let mut config = config;
    for (record, optional) in [
        ("MerkleProtectedHeader", &["kid"][..]),
        ("MerkleIssuerClaims", &["exp", "nbf", "iat"][..]),
        (
            "MerkleHolderClaims",
            &["exp", "nbf", "iat", "disclosure_set_hash"][..],
        ),
    ] {
        let path = format!("{CREDENTIAL_PACKAGE}.{record}");
        config = config
            .message_attribute(&path, "#[derive(::serde::Deserialize)]")
            .string_type_custom_in("crate::GuardedJsonString", &[path.as_str()]);
        for field in optional {
            config = config.field_attribute(
                format!("{path}.{field}"),
                r#"#[serde(default, deserialize_with = "crate::legacy_present::deserialize_option")]"#,
            );
        }
    }
    config = config.field_attribute(
        format!("{CREDENTIAL_PACKAGE}.MerkleHolderClaims.aud"),
        r#"#[serde(deserialize_with = "crate::legacy_siop_audience::deserialize")]"#,
    );
    for message in [
        "SdJwtVcRegisteredClaims",
        "SdJwtVcStatusClaim",
        "SdJwtVcTokenStatusListReference",
    ] {
        config = config.message_attribute(format!("{CREDENTIAL_PACKAGE}.{message}"), SERIALIZE);
    }
    for member in ["sub", "iat", "nbf", "exp", "vct"] {
        config = config.field_attribute(
            format!("{CREDENTIAL_PACKAGE}.SdJwtVcRegisteredClaims.{member}"),
            "#[serde(skip_serializing_if = \"Option::is_none\")]",
        );
    }
    for member in ["cnf", "status"] {
        config = config.field_attribute(
            format!("{CREDENTIAL_PACKAGE}.SdJwtVcRegisteredClaims.{member}"),
            "#[serde(skip_serializing_if = \"::buffa::json_helpers::skip_if::is_unset_message_field\")]",
        );
    }
    Ok(config
        .field_attribute(
            format!("{CREDENTIAL_PACKAGE}.SdJwtVcRegisteredClaims.aka_vcts"),
            r#"#[serde(skip_serializing_if = "<[_]>::is_empty")]"#,
        )
        .message_attribute(
            format!("{CREDENTIAL_PACKAGE}.LegacySdJwtDisclosure"),
            format!("{SERDE} #[serde(rename = \"SdJwtDisclosure\")]"),
        )
        .field_attribute(
            format!("{CREDENTIAL_PACKAGE}.LegacySdJwtDisclosure.value"),
            "#[serde(deserialize_with = \"crate::legacy_json_value::deserialize_required\")]",
        )
        .message_attribute(
            format!("{CREDENTIAL_PACKAGE}.LegacyDisclosureRecord"),
            format!("{SERDE} #[serde(rename = \"DisclosureRecord\")]"),
        )
        .message_attribute(
            format!("{CREDENTIAL_PACKAGE}.LegacySdJwtArtifact"),
            format!("{SERDE} #[serde(rename = \"SdJwtArtifact\")]"),
        )
        .string_type_custom_in(
            "crate::GuardedJsonString",
            &[
                format!("{CREDENTIAL_PACKAGE}.LegacyDisclosureRecord"),
                format!("{CREDENTIAL_PACKAGE}.LegacySdJwtArtifact"),
                format!("{CREDENTIAL_PACKAGE}.LegacySdJwtDisclosure"),
            ],
        )
        .message_attribute(key_binding, SERIALIZE)
        .message_attribute(
            ".identity.credential.legacy.v1.LegacyMerkleKeyBindingClaims",
            SERIALIZE,
        )
        .string_type_custom_in(
            "crate::GuardedJsonString",
            &[".identity.credential.legacy.v1.LegacyMerkleKeyBindingClaims"],
        )
        .field_attribute(
            ".identity.credential.legacy.v1.LegacyMerkleKeyBindingClaims.binding",
            "#[serde(flatten)]",
        )
        .message_attribute(array_digest, SERIALIZE)
        .message_attribute(confirmation, SERIALIZE)
        .string_type_custom_in("crate::GuardedJsonString", &[key_binding, array_digest])
        .bytes_type_custom_in("crate::GuardedBytes", &[confirmation])
        .field_attribute(
            ".identity.credential.legacy.v1.SdJwtArrayDigest.digest",
            format!("#[serde(rename = {digest_name:?})]"),
        ))
}
