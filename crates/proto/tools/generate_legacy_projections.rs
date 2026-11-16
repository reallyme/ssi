// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Generates the legacy JSON and CBOR projections from the Buf descriptor set.

use std::path::Path;

use buffa::Message;
use buffa_descriptor::generated::descriptor::FileDescriptorSet;

mod generate_contact_projection;
mod generate_signed_transport_fields;

const SCHEMAS: [&str; 10] = [
    "identity/credential/legacy/v1/commitment_value.proto",
    "identity/credential/legacy/v1/disclosure_item.proto",
    "identity/credential/legacy/v1/jwt_payload.proto",
    "identity/did/attestation/legacy/v1/core_attestation.proto",
    "identity/did/projection/legacy/v1/projection_binding.proto",
    "identity/did/validation/legacy/v1/diagnostic.proto",
    "identity/eudi/registration/legacy/v1/digest_material.proto",
    "identity/presentation/policy/legacy/v1/disclosure_policy.proto",
    "identity/profile/legacy/v1/profile.proto",
    "identity/trust/revocation/legacy/v1/revocation.proto",
];
const ATTESTATION_PACKAGE: &str = ".identity.did.attestation.legacy.v1";
const CREDENTIAL_PACKAGE: &str = ".identity.credential.legacy.v1";
const DIAGNOSTIC_PACKAGE: &str = ".identity.did.validation.legacy.v1";
const POLICY_PACKAGE: &str = ".identity.presentation.policy.legacy.v1";
const PROFILE_PACKAGE: &str = ".identity.profile.legacy.v1";
const PROJECTION_PACKAGE: &str = ".identity.did.projection.legacy.v1";
const REGISTRATION_PACKAGE: &str = ".identity.eudi.registration.legacy.v1";
const REVOCATION_PACKAGE: &str = ".identity.trust.revocation.legacy.v1";
const MESSAGE: &str = ".identity.credential.legacy.v1.LegacyCommitmentValue";
const SERDE: &str = "#[derive(::serde::Serialize, ::serde::Deserialize)]";
const SERIALIZE: &str = "#[derive(::serde::Serialize)]";

#[derive(Debug)]
enum GenerationError {
    InvalidArguments,
    GenerateBindings,
    ReadDescriptor,
    UnsupportedContactSchema,
    WriteContactProjection,
    UnsupportedSignedTransportSchema,
    WriteSignedTransportFields,
}

fn main() -> Result<(), GenerationError> {
    let mut arguments = std::env::args_os().skip(1);
    let (Some(descriptor), Some(output), Some(contact_output), None) = (
        arguments.next(),
        arguments.next(),
        arguments.next(),
        arguments.next(),
    ) else {
        return Err(GenerationError::InvalidArguments);
    };

    // These compatibility projections use the original Serde field names,
    // preserve explicit nulls, and represent integers as JSON numbers.
    let config = buffa_build::Config::new()
        .descriptor_set(&descriptor)
        .files(&SCHEMAS)
        .out_dir(&output)
        .preserve_unknown_fields(false)
        .generate_json(false)
        .zeroize_in(&[
            CREDENTIAL_PACKAGE, ATTESTATION_PACKAGE, DIAGNOSTIC_PACKAGE, POLICY_PACKAGE,
            PROFILE_PACKAGE, PROJECTION_PACKAGE, REGISTRATION_PACKAGE, REVOCATION_PACKAGE,
        ])
        .borrowed_views_only_in(&[
            CREDENTIAL_PACKAGE, ATTESTATION_PACKAGE, DIAGNOSTIC_PACKAGE, POLICY_PACKAGE,
            PROFILE_PACKAGE, PROJECTION_PACKAGE, REGISTRATION_PACKAGE, REVOCATION_PACKAGE,
        ])
        .emit_custom_type_impls(false)
        .string_type_custom_in("::buffa_types::sensitive::SecretString", &[CREDENTIAL_PACKAGE])
        .string_type_custom_in(
            "crate::GuardedJsonString",
            &[ATTESTATION_PACKAGE, DIAGNOSTIC_PACKAGE, POLICY_PACKAGE, PROJECTION_PACKAGE, REGISTRATION_PACKAGE],
        )
        .string_type_custom_in(
            "crate::GuardedJsonLabel",
            &[
                ".identity.did.validation.legacy.v1.LegacyDidValidationIssue.code",
                ".identity.did.validation.legacy.v1.LegacyDidValidationIssue.location",
                ".identity.presentation.policy.legacy.v1.LegacyVpPolicy.allowed_issuer_algorithms",
                ".identity.presentation.policy.legacy.v1.LegacyVpPolicy.allowed_holder_algorithms",
                ".identity.presentation.policy.legacy.v1.LegacyRequiredClaim.mode",
                PROFILE_PACKAGE,
                REVOCATION_PACKAGE,
            ],
        )
        .bytes_type_custom_in("crate::CommitmentJsonValue", &[MESSAGE])
        .bytes_type_custom_in(
            "crate::GuardedBytes",
            &[".identity.presentation.policy.legacy.v1.LegacyPredicateOctets"],
        )
        .type_attribute(MESSAGE, SERIALIZE)
        .field_attribute(
            ".identity.credential.legacy.v1.LegacyCommitmentValue.t",
            "#[serde(serialize_with = \"::buffa::json_helpers::string_policy::serialize\")]",
        )
        .type_attribute(
            ".identity.credential.legacy.v1.LegacyDisclosureItem",
            SERDE,
        )
        .type_attribute(
            ".identity.credential.legacy.v1.LegacyDisclosurePathNode",
            "#[derive(::serde::Serialize, ::serde::Deserialize)] #[serde(transparent)]",
        )
        .field_attribute(
            ".identity.credential.legacy.v1.LegacyDisclosureItem.claim_path",
            "#[serde(serialize_with = \"::buffa::json_helpers::string_policy::serialize\", deserialize_with = \"crate::deserialize_legacy_claim_path\")]",
        )
        .message_attribute(
            ".identity.did.validation.legacy.v1.LegacyDidValidationIssue",
            SERDE,
        )
        .message_attribute(".identity.presentation.policy.legacy.v1.LegacyVpPolicy", SERDE)
        .message_attribute(".identity.presentation.policy.legacy.v1.LegacyRequiredClaim", SERDE)
        .message_attribute(".identity.presentation.policy.legacy.v1.LegacyPredicateRange", SERDE)
        .field_attribute(
            ".identity.presentation.policy.legacy.v1.LegacyVpPolicy.allowed_claimsets",
            "#[serde(default)]",
        )
        .field_attribute(
            ".identity.presentation.policy.legacy.v1.LegacyPredicateOctets.octets",
            "#[serde(serialize_with = \"crate::legacy_json_bytes::serialize_octets\", deserialize_with = \"crate::legacy_policy_operand::deserialize_octets\")]",
        )
        .message_attribute(
            ".identity.presentation.policy.legacy.v1.LegacyClaimsetAllowList",
            "#[derive(::serde::Serialize, ::serde::Deserialize)] #[serde(transparent)]",
        )
        .message_attribute(
            ".identity.presentation.policy.legacy.v1.LegacyPredicateOctets",
            "#[derive(::serde::Serialize, ::serde::Deserialize)] #[serde(transparent)]",
        )
        .message_attribute(
            ".identity.presentation.policy.legacy.v1.LegacyPredicateSet",
            "#[derive(::serde::Serialize, ::serde::Deserialize)] #[serde(transparent)]",
        )
        .oneof_attribute(".identity.presentation.policy.legacy.v1.LegacyPredicateOperand.kind", SERDE)
        .field_attribute(
            ".identity.presentation.policy.legacy.v1.LegacyPredicateOperand.kind.none",
            "#[serde(deserialize_with = \"crate::legacy_policy_operand::deserialize_none\")]",
        )
        .message_attribute(ATTESTATION_PACKAGE, SERDE)
        .message_attribute(
            PROFILE_PACKAGE,
            "#[derive(::serde::Serialize, ::serde::Deserialize)] #[serde(transparent)]",
        )
        .message_attribute(REVOCATION_PACKAGE, SERDE)
        .field_attribute(
            ".identity.trust.revocation.legacy.v1.LegacyOcspPolicy.max_age_secs",
            "#[serde(skip_serializing_if = \"Option::is_none\")]",
        )
        .field_attribute(
            ".identity.trust.revocation.legacy.v1.LegacyRevocationEvidenceMeta.expires_at_unix",
            "#[serde(skip_serializing_if = \"Option::is_none\")]",
        );
    configure_jwt_claims_json(configure_projection_json(configure_registration_json(
        config,
    )))
    .compile()
    .map_err(|_| GenerationError::GenerateBindings)?;
    let bytes = std::fs::read(&descriptor).map_err(|_| GenerationError::ReadDescriptor)?;
    let descriptors = FileDescriptorSet::decode_from_slice(&bytes)
        .map_err(|_| GenerationError::ReadDescriptor)?;
    generate_contact_projection::write_bindings(&descriptors, Path::new(&contact_output))?;
    generate_signed_transport_fields::write_bindings(
        &descriptors,
        &Path::new(&output).join("identity.credential.v1.signed_credential_transport.__cbor.rs"),
    )
}

fn configure_jwt_claims_json(mut config: buffa_build::Config) -> buffa_build::Config {
    for (message, serde_name) in [
        ("LegacyVcJwtPayload", "VcJwtPayload"),
        ("LegacyJwtVcPayload", "JwtVcPayload"),
    ] {
        let path = format!("{CREDENTIAL_PACKAGE}.{message}");
        config = config
            .message_attribute(
                &path,
                format!("{SERDE} #[serde(rename = \"{serde_name}\")]"),
            )
            .string_type_custom_in("crate::GuardedJsonString", &[&path]);
        for field in ["nbf", "exp", "iat", "jti", "vc_proto"] {
            config = config.field_attribute(
                format!("{path}.{field}"),
                "#[serde(skip_serializing_if = \"Option::is_none\")]",
            );
        }
    }
    config
}

fn configure_projection_json(config: buffa_build::Config) -> buffa_build::Config {
    let mut config = config.message_attribute(
        PROJECTION_PACKAGE,
        "#[derive(::serde::Serialize)] #[serde(rename_all = \"camelCase\")]",
    );
    for field in [
        "hardware_bound",
        "biometric_protected",
        "user_verification_method",
        "device_model",
        "eudi_level_of_assurance",
        "eudi_schema_version",
    ] {
        config = config.field_attribute(
            format!("{PROJECTION_PACKAGE}.LegacyDidProjectionBinding.{field}"),
            "#[serde(skip_serializing_if = \"Option::is_none\")]",
        );
    }
    for field in ["dns", "wellknown"] {
        config = config.field_attribute(
            format!("{PROJECTION_PACKAGE}.LegacyProjectionDomain.{field}"),
            "#[serde(skip_serializing_if = \"::buffa::json_helpers::skip_if::is_unset_message_field\")]",
        );
    }
    config
}

fn configure_registration_json(config: buffa_build::Config) -> buffa_build::Config {
    let mut config = config
        .message_attribute(REGISTRATION_PACKAGE, SERIALIZE)
        .bytes_type_custom_in("crate::GuardedBytes", &[REGISTRATION_PACKAGE]);
    for field in [
        "national_register_reference_digest",
        "registration_snapshot_digest",
    ] {
        config = config.field_attribute(
            format!("{REGISTRATION_PACKAGE}.LegacyRegistrationBinding.{field}"),
            "#[serde(serialize_with = \"crate::legacy_json_bytes::serialize_octets\")]",
        );
    }
    for field in [
        "purpose",
        "credentials",
        "service_description",
        "entitlements",
        "privacy_policy",
        "info_uri",
        "support_uri",
        "supervisory_authority",
    ] {
        config = config.field_attribute(
            format!("{REGISTRATION_PACKAGE}.LegacyWrprcSemanticClaims.{field}"),
            "#[serde(serialize_with = \"crate::legacy_json_bytes::serialize_raw_json\")]",
        );
    }
    for field in ["provides_attestations", "intermediary"] {
        config = config.field_attribute(
            format!("{REGISTRATION_PACKAGE}.LegacyWrprcSemanticClaims.{field}"),
            "#[serde(serialize_with = \"crate::legacy_json_bytes::serialize_optional_raw_json\")]",
        );
    }
    config
}
