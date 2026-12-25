// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Serde compatibility rules for the schema-owned did:me JSON projection.

pub(super) fn configure(mut config: buffa_build::Config) -> buffa_build::Config {
    const PACKAGE: &str = ".identity.did.document.legacy.v1";
    // Serialize the controller through its required untagged oneof. The
    // generated decoder dispatches directly without buffering plaintext.
    config = config
        .message_attribute(
            format!("{PACKAGE}.LegacyController"),
            "#[derive(::serde::Serialize)] #[serde(transparent)]",
        )
        .oneof_struct_field_attribute(
            format!("{PACKAGE}.LegacyController.kind"),
            r#"#[serde(serialize_with = "crate::legacy_wire_value::serialize_required")]"#,
        )
        .oneof_attribute(
            format!("{PACKAGE}.LegacyController.kind"),
            "#[derive(::serde::Serialize)] #[serde(untagged)]",
        )
        .message_attribute(
            format!("{PACKAGE}.LegacyControllers"),
            "#[derive(::serde::Serialize)] #[serde(transparent)]",
        );
    config = config.message_attribute(
        format!("{PACKAGE}.LegacyDIDDocument"),
        "#[derive(::serde::Serialize, ::serde::Deserialize)] #[serde(rename_all = \"camelCase\")]",
    );
    config = config.field_attribute(
        format!("{PACKAGE}.LegacyDIDDocument.context"),
        "#[serde(rename = \"@context\")]",
    );
    config = config.field_attribute(
        format!("{PACKAGE}.LegacyDIDDocument.controller"),
        "#[serde(deserialize_with = \"crate::legacy_present::deserialize_message\")]",
    );
    config = config.field_attribute(
        format!("{PACKAGE}.LegacyDIDDocument.also_known_as"),
        "#[serde(default, skip_serializing_if = \"::buffa::json_helpers::skip_if::is_empty_vec\")]",
    );
    config = config.field_attribute(
        format!("{PACKAGE}.LegacyDIDDocument.prev"),
        "#[serde(skip_serializing_if = \"Option::is_none\")]",
    );
    config = config.field_attribute(
        format!("{PACKAGE}.LegacyDIDDocument.nonce"),
        "#[serde(skip_serializing_if = \"Option::is_none\")]",
    );
    config = config.field_attribute(
        format!("{PACKAGE}.LegacyDIDDocument.hardware_bound"),
        "#[serde(skip_serializing_if = \"Option::is_none\")]",
    );
    config = config.field_attribute(
        format!("{PACKAGE}.LegacyDIDDocument.biometric_protected"),
        "#[serde(skip_serializing_if = \"Option::is_none\")]",
    );
    config = config.field_attribute(
        format!("{PACKAGE}.LegacyDIDDocument.user_verification_method"),
        "#[serde(skip_serializing_if = \"Option::is_none\")]",
    );
    config = config.field_attribute(
        format!("{PACKAGE}.LegacyDIDDocument.device_model"),
        "#[serde(skip_serializing_if = \"Option::is_none\")]",
    );
    config = config.field_attribute(
        format!("{PACKAGE}.LegacyDIDDocument.key_history"),
        "#[serde(default)]",
    );
    config = config.field_attribute(
        format!("{PACKAGE}.LegacyDIDDocument.verification_method"),
        "#[serde(default)]",
    );
    config = config.field_attribute(
        format!("{PACKAGE}.LegacyDIDDocument.authentication"),
        "#[serde(default)]",
    );
    config = config.field_attribute(
        format!("{PACKAGE}.LegacyDIDDocument.assertion_method"),
        "#[serde(default)]",
    );
    config = config.field_attribute(
        format!("{PACKAGE}.LegacyDIDDocument.capability_invocation"),
        "#[serde(default)]",
    );
    config = config.field_attribute(
        format!("{PACKAGE}.LegacyDIDDocument.key_agreement"),
        "#[serde(default)]",
    );
    config = config.field_attribute(
        format!("{PACKAGE}.LegacyDIDDocument.service"),
        "#[serde(default, skip_serializing_if = \"::buffa::json_helpers::skip_if::is_empty_vec\")]",
    );
    config = config.field_attribute(format!("{PACKAGE}.LegacyDIDDocument.update_policy"), "#[serde(default, skip_serializing_if = \"::buffa::json_helpers::skip_if::is_unset_message_field\")]");
    config = config.field_attribute(
        format!("{PACKAGE}.LegacyDIDDocument.attestations"),
        "#[serde(default)]",
    );
    config = config.field_attribute(format!("{PACKAGE}.LegacyDIDDocument.data_integrity_proof"), "#[serde(default, rename = \"proof\", skip_serializing_if = \"::buffa::json_helpers::skip_if::is_unset_message_field\")]");
    config = config.field_attribute(
        format!("{PACKAGE}.LegacyDIDDocument.domain_verification"),
        "#[serde(default, skip_serializing_if = \"::buffa::json_helpers::skip_if::is_empty_vec\")]",
    );
    config = config.field_attribute(
        format!("{PACKAGE}.LegacyDIDDocument.eudi_level_of_assurance"),
        "#[serde(skip_serializing_if = \"Option::is_none\")]",
    );
    config = config.field_attribute(
        format!("{PACKAGE}.LegacyDIDDocument.eudi_schema_version"),
        "#[serde(skip_serializing_if = \"Option::is_none\")]",
    );
    config = config.message_attribute(
        format!("{PACKAGE}.LegacyVerificationMethod"),
        "#[derive(::serde::Serialize, ::serde::Deserialize)] #[serde(rename_all = \"camelCase\")]",
    );
    config = config.field_attribute(
        format!("{PACKAGE}.LegacyVerificationMethod.vm_type"),
        "#[serde(rename = \"type\")]",
    );
    config = config.field_attribute(
        format!("{PACKAGE}.LegacyVerificationMethod.algorithm"),
        "#[serde(skip_serializing_if = \"Option::is_none\")]",
    );
    config = config.message_attribute(
        format!("{PACKAGE}.LegacyService"),
        "#[derive(::serde::Serialize, ::serde::Deserialize)] #[serde(rename_all = \"camelCase\")]",
    );
    config = config.field_attribute(
        format!("{PACKAGE}.LegacyService.service_type"),
        "#[serde(rename = \"type\")]",
    );
    config = config.field_attribute(
        format!("{PACKAGE}.LegacyService.service_endpoint"),
        "#[serde(deserialize_with = \"crate::legacy_json_value::deserialize_required\")]",
    );
    config = config.message_attribute(
        format!("{PACKAGE}.LegacyUpdatePolicy"),
        "#[derive(::serde::Serialize, ::serde::Deserialize)] #[serde(rename_all = \"camelCase\")]",
    );
    config = config.field_attribute(
        format!("{PACKAGE}.LegacyUpdatePolicy.threshold"),
        "#[serde(skip_serializing_if = \"Option::is_none\")]",
    );
    config = config.message_attribute(
        format!("{PACKAGE}.LegacyAttestation"),
        "#[derive(::serde::Serialize, ::serde::Deserialize)] #[serde(rename_all = \"camelCase\")]",
    );
    config = config.message_attribute(
        format!("{PACKAGE}.LegacyDataIntegrityProof"),
        "#[derive(::serde::Serialize, ::serde::Deserialize)] #[serde(rename_all = \"camelCase\")]",
    );
    config = config.field_attribute(
        format!("{PACKAGE}.LegacyDataIntegrityProof.proof_type"),
        "#[serde(rename = \"type\")]",
    );
    config = config.field_attribute(
        format!("{PACKAGE}.LegacyDataIntegrityProof.cryptosuite"),
        "#[serde(skip_serializing_if = \"Option::is_none\")]",
    );
    config = config.field_attribute(
        format!("{PACKAGE}.LegacyDataIntegrityProof.proof_purpose"),
        "#[serde(skip_serializing_if = \"Option::is_none\")]",
    );
    config = config.field_attribute(
        format!("{PACKAGE}.LegacyDataIntegrityProof.verification_method"),
        "#[serde(skip_serializing_if = \"Option::is_none\")]",
    );
    config = config.field_attribute(
        format!("{PACKAGE}.LegacyDataIntegrityProof.created"),
        "#[serde(skip_serializing_if = \"Option::is_none\")]",
    );
    config = config.field_attribute(
        format!("{PACKAGE}.LegacyDataIntegrityProof.jws"),
        "#[serde(skip_serializing_if = \"Option::is_none\")]",
    );
    config = config.message_attribute(
        format!("{PACKAGE}.LegacyDomainVerification"),
        "#[derive(::serde::Serialize, ::serde::Deserialize)] #[serde(rename_all = \"camelCase\")]",
    );
    config = config.field_attribute(
        format!("{PACKAGE}.LegacyDomainVerification.verification_type"),
        "#[serde(rename = \"type\")]",
    );
    config = config.field_attribute(format!("{PACKAGE}.LegacyDomainVerification.dns"), "#[serde(default, skip_serializing_if = \"::buffa::json_helpers::skip_if::is_unset_message_field\")]");
    config = config.field_attribute(format!("{PACKAGE}.LegacyDomainVerification.wellknown"), "#[serde(default, skip_serializing_if = \"::buffa::json_helpers::skip_if::is_unset_message_field\")]");
    config = config.message_attribute(
        format!("{PACKAGE}.LegacyDNSBinding"),
        "#[derive(::serde::Serialize, ::serde::Deserialize)] #[serde(rename_all = \"camelCase\")]",
    );
    config = config.message_attribute(
        format!("{PACKAGE}.LegacyWellKnownBinding"),
        "#[derive(::serde::Serialize, ::serde::Deserialize)] #[serde(rename_all = \"camelCase\")]",
    );
    config
}
