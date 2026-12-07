// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Generates the legacy JSON and CBOR projections from the Buf descriptor set.

use std::path::Path;

use buffa::Message;
use buffa_descriptor::generated::descriptor::FileDescriptorSet;

mod generate_contact_projection;
mod generate_legacy_did;
mod generate_legacy_jades;
mod generate_legacy_mdoc;
mod generate_legacy_oauth;
mod generate_legacy_registration;
mod generate_legacy_sd_jwt;
mod generate_legacy_values;
mod generate_signed_transport_fields;

const SD_JWT_SCHEMA: &str = "identity/credential/legacy/v1/sd_jwt.proto";
const SCHEMAS: [&str; 22] = [
    "identity/credential/mdoc/legacy/v1/mdoc.proto",
    "identity/did/document/legacy/v1/document.proto",
    "identity/trust/jades/legacy/v1/header.proto",
    "identity/oauth/legacy/v1/metadata.proto",
    "identity/oauth/legacy/v1/authorization.proto",
    "identity/status/legacy/v1/token_status_list.proto",
    "identity/delivery/siop/legacy/v1/id_token.proto",
    "identity/delivery/web/legacy/v1/wallet_delivery.proto",
    "identity/credential/legacy/v1/commitment_value.proto",
    "identity/credential/legacy/v1/disclosure_item.proto",
    "identity/credential/legacy/v1/jwk_thumbprint.proto",
    "identity/credential/legacy/v1/jwt_payload.proto",
    SD_JWT_SCHEMA,
    "identity/eudi/registration/legacy/v1/metadata.proto",
    "identity/eudi/registration/legacy/v1/registration.proto",
    "identity/did/attestation/legacy/v1/core_attestation.proto",
    "identity/did/projection/legacy/v1/projection_binding.proto",
    "identity/did/validation/legacy/v1/diagnostic.proto",
    "identity/eudi/registration/legacy/v1/digest_material.proto",
    "identity/presentation/policy/legacy/v1/disclosure_policy.proto",
    "identity/profile/legacy/v1/profile.proto",
    "identity/trust/revocation/legacy/v1/revocation.proto",
];
const DID_DOCUMENT_PACKAGE: &str = ".identity.did.document.legacy.v1";
const ATTESTATION_PACKAGE: &str = ".identity.did.attestation.legacy.v1";
const CREDENTIAL_PACKAGE: &str = ".identity.credential.legacy.v1";
const DIAGNOSTIC_PACKAGE: &str = ".identity.did.validation.legacy.v1";
const POLICY_PACKAGE: &str = ".identity.presentation.policy.legacy.v1";
const PROFILE_PACKAGE: &str = ".identity.profile.legacy.v1";
const WALLET_PACKAGE: &str = ".identity.delivery.web.legacy.v1";
const SIOP_PACKAGE: &str = ".identity.delivery.siop.legacy.v1";
const STATUS_PACKAGE: &str = ".identity.status.legacy.v1";
const OAUTH_PACKAGE: &str = ".identity.oauth.legacy.v1";
const JSON_PACKAGE: &str = ".identity.json.legacy.v1";
const JADES_PACKAGE: &str = ".identity.trust.jades.legacy.v1";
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
    UnsupportedSdJwtSchema,
    UnsupportedJadesSchema,
    UnsupportedLegacyValueSchema,
    UnsupportedRegistrationSchema,
    WriteLegacyValueBindings,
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
    let bytes = std::fs::read(&descriptor).map_err(|_| GenerationError::ReadDescriptor)?;
    let descriptors = FileDescriptorSet::decode_from_slice(&bytes)
        .map_err(|_| GenerationError::ReadDescriptor)?;

    // These compatibility projections use the original Serde field names,
    // preserve explicit nulls, and represent integers as JSON numbers.
    let config = buffa_build::Config::new()
        .descriptor_set(&descriptor)
        .extern_path(JSON_PACKAGE, "crate::generated::legacy_json")
        .extern_path(".identity.presentation.legacy.v1", "crate::generated::proto::identity::presentation::legacy::v1")
        .extern_path(".reallyme.crypto.v1", "::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1")
        .extern_path(".identity.credential.v1", "crate::generated::proto::identity::credential::v1")
        .files(&SCHEMAS)
        .out_dir(&output)
        .preserve_unknown_fields(false)
        .generate_json(false)
        .zeroize_in(&[
            DID_DOCUMENT_PACKAGE, CREDENTIAL_PACKAGE, ATTESTATION_PACKAGE, DIAGNOSTIC_PACKAGE, POLICY_PACKAGE,
            PROFILE_PACKAGE, PROJECTION_PACKAGE, REGISTRATION_PACKAGE, REVOCATION_PACKAGE,
            WALLET_PACKAGE, SIOP_PACKAGE, STATUS_PACKAGE, OAUTH_PACKAGE, JADES_PACKAGE,
        ])
        .borrowed_views_only_in(&[
            DID_DOCUMENT_PACKAGE, CREDENTIAL_PACKAGE, ATTESTATION_PACKAGE, DIAGNOSTIC_PACKAGE, POLICY_PACKAGE,
            PROFILE_PACKAGE, PROJECTION_PACKAGE, REGISTRATION_PACKAGE, REVOCATION_PACKAGE,
            WALLET_PACKAGE, SIOP_PACKAGE, STATUS_PACKAGE, OAUTH_PACKAGE, JADES_PACKAGE,
        ])
        .emit_custom_type_impls(false)
        .string_type_custom_in("::buffa_types::sensitive::SecretString", &[CREDENTIAL_PACKAGE])
        .string_type_custom_in(
            "crate::GuardedJsonString",
            &[DID_DOCUMENT_PACKAGE, ATTESTATION_PACKAGE, DIAGNOSTIC_PACKAGE, POLICY_PACKAGE, PROJECTION_PACKAGE, REGISTRATION_PACKAGE, WALLET_PACKAGE, SIOP_PACKAGE, STATUS_PACKAGE, OAUTH_PACKAGE, JADES_PACKAGE, REVOCATION_PACKAGE],
        )
        .string_type_custom_in("crate::GuardedJsonLabel", &[PROFILE_PACKAGE])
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
        .message_attribute(format!("{ATTESTATION_PACKAGE}.LegacyCoreAttestation"), SERDE)
        .message_attribute(format!("{ATTESTATION_PACKAGE}.LegacyDataIntegrityHeader"), format!("{SERDE} #[serde(deny_unknown_fields)]"))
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
    let config = generate_legacy_values::configure_fields(config, &descriptors)?;
    let config = generate_legacy_mdoc::configure(configure_jwt_claims_json(
        configure_projection_json(configure_registration_json(config)),
    ));
    let config = generate_legacy_registration::configure(config, &descriptors)?
        .message_attribute(
            ".identity.eudi.registration.legacy.v1.ArtifactDigest",
            "#[serde(transparent)]",
        )
        .bytes_type_custom_in(
            "crate::GuardedBytes",
            &[".identity.eudi.registration.legacy.v1.ArtifactDigest"],
        )
        .field_attribute(
            ".identity.eudi.registration.legacy.v1.ArtifactDigest.value",
            "#[serde(serialize_with = \"crate::legacy_json_bytes::serialize_sha256_octets\")]",
        )
        .message_attribute(
            ".identity.eudi.registration.legacy.v1.CredentialMetadata",
            "#[serde(transparent)]",
        )
        .oneof_struct_field_attribute(
            ".identity.eudi.registration.legacy.v1.CredentialMetadata.kind",
            "#[serde(serialize_with = \"crate::legacy_wire_value::serialize_required\")]",
        )
        .oneof_attribute(
            ".identity.eudi.registration.legacy.v1.CredentialMetadata.kind",
            "#[derive(::serde::Serialize)] #[serde(untagged)]",
        );
    let config = generate_legacy_oauth::configure(configure_status_json(configure_siop_json(
        configure_jwk_thumbprint_json(config),
    )));
    generate_legacy_did::configure(configure_wallet_delivery_json(
        generate_legacy_sd_jwt::configure(
            generate_legacy_jades::configure(config, &descriptors)?,
            &descriptors,
        )?,
    ))
    .compile()
    .map_err(|_| GenerationError::GenerateBindings)?;
    // The shared value graph is generated separately so consumers of legacy
    // records resolve its owner through one neutral, canonical module.
    buffa_build::Config::new()
        .descriptor_set(&descriptor)
        .files(&["identity/json/legacy/v1/value.proto"])
        .out_dir(&output)
        .preserve_unknown_fields(false)
        .generate_json(false)
        .zeroize_in(&[JSON_PACKAGE])
        .borrowed_views_only_in(&[JSON_PACKAGE])
        .emit_custom_type_impls(false)
        .string_type_custom_in("crate::GuardedJsonString", &[JSON_PACKAGE])
        .compile()
        .map_err(|_| GenerationError::GenerateBindings)?;
    generate_legacy_values::write_bindings(
        &descriptors,
        &Path::new(&output).join("legacy_wire_labels.rs"),
    )?;
    generate_contact_projection::write_bindings(&descriptors, Path::new(&contact_output))?;
    generate_signed_transport_fields::write_bindings(
        &descriptors,
        &Path::new(&output).join("identity.credential.v1.signed_credential_transport.__cbor.rs"),
    )
}

fn configure_status_json(mut config: buffa_build::Config) -> buffa_build::Config {
    for (message, name) in [
        ("LegacyTokenStatusListClaims", "TokenStatusListClaims"),
        ("LegacyTokenStatusListPayload", "TokenStatusListPayload"),
        ("TokenStatusX5cProtectedHeader", "X5cProtectedHeader"),
        (
            "TokenStatusListAggregationDocument",
            "TokenStatusListAggregationDocument",
        ),
    ] {
        config = config.message_attribute(
            format!("{STATUS_PACKAGE}.{message}"),
            format!("{SERDE} #[serde(rename = {name:?})]"),
        );
    }
    for message in [
        "LegacyTokenStatusListPayload",
        "TokenStatusX5cProtectedHeader",
    ] {
        config = config.message_attribute(
            format!("{STATUS_PACKAGE}.{message}"),
            "#[serde(deny_unknown_fields)]",
        );
    }
    for field in [
        "LegacyTokenStatusListClaims.exp",
        "LegacyTokenStatusListClaims.ttl",
        "LegacyTokenStatusListPayload.aggregation_uri",
    ] {
        config = config.field_attribute(
            format!("{STATUS_PACKAGE}.{field}"),
            "#[serde(skip_serializing_if = \"Option::is_none\")]",
        );
    }
    config.field_attribute(
        format!("{STATUS_PACKAGE}.LegacyTokenStatusListPayload.bits"),
        "#[serde(deserialize_with = \"crate::legacy_status_bits::deserialize\")]",
    )
}

fn configure_siop_json(mut config: buffa_build::Config) -> buffa_build::Config {
    for (message, name) in [
        ("LegacySiopIdTokenClaims", "SiopIdTokenClaims"),
        ("LegacySiopSubjectJwk", "SiopSubjectJwk"),
        ("LegacySiopProtectedHeader", "JwtProtectedHeader"),
    ] {
        config = config.message_attribute(
            format!("{SIOP_PACKAGE}.{message}"),
            format!("{SERDE} #[serde(rename = {name:?})]"),
        );
    }
    for field in ["LegacySiopIdTokenClaims.azp", "LegacySiopSubjectJwk.y"] {
        config = config.field_attribute(
            format!("{SIOP_PACKAGE}.{field}"),
            "#[serde(default, skip_serializing_if = \"Option::is_none\")]",
        );
    }
    config
        .field_attribute(
            format!("{SIOP_PACKAGE}.LegacySiopIdTokenClaims.sub_jwk"),
            "#[serde(default, skip_serializing_if = \"::buffa::json_helpers::skip_if::is_unset_message_field\")]",
        )
        .field_attribute(
            format!("{SIOP_PACKAGE}.LegacySiopIdTokenClaims.aud"),
            "#[serde(serialize_with = \"crate::legacy_siop_audience::serialize\", deserialize_with = \"crate::legacy_siop_audience::deserialize\")]",
        )
}

fn configure_jwk_thumbprint_json(mut config: buffa_build::Config) -> buffa_build::Config {
    let path = ".identity.credential.legacy.v1.JwkThumbprintProjection";
    config = config
        .message_attribute(path, SERIALIZE)
        .string_type_custom_in("crate::GuardedJsonString", &[path]);
    for field in ["crv", "e", "k", "n", "x", "y"] {
        config = config.field_attribute(
            format!("{path}.{field}"),
            "#[serde(skip_serializing_if = \"Option::is_none\")]",
        );
    }
    config
}

fn configure_wallet_delivery_json(config: buffa_build::Config) -> buffa_build::Config {
    config
        .message_attribute(
            ".identity.delivery.web.legacy.v1.LegacyDeliveryProtectedHeader",
            SERDE,
        )
        .message_attribute(
            ".identity.delivery.web.legacy.v1.LegacyGoogleWalletObject",
            format!("{SERDE} #[serde(rename = \"GoogleWalletObject\")]"),
        )
        .message_attribute(
            ".identity.delivery.web.legacy.v1.LegacyGoogleWalletHeader",
            format!("{SERDE} #[serde(rename = \"Header\")]"),
        )
        .message_attribute(
            ".identity.delivery.web.legacy.v1.LegacyGoogleWalletTextModule",
            format!("{SERDE} #[serde(rename = \"TextModule\")]"),
        )
        .message_attribute(
            ".identity.delivery.web.legacy.v1.GoogleWalletSaveClaims",
            SERIALIZE,
        )
        .field_attribute(
            ".identity.delivery.web.legacy.v1.LegacyGoogleWalletObject.text_modules",
            "#[serde(default)]",
        )
        .bytes_type_custom_in("crate::GuardedBytes", &[WALLET_PACKAGE])
        .field_attribute(
            ".identity.delivery.web.legacy.v1.GoogleWalletSaveClaims.payload",
            "#[serde(serialize_with = \"crate::legacy_json_bytes::serialize_raw_json\")]",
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
    let mut config = config.bytes_type_custom_in("crate::GuardedBytes", &[REGISTRATION_PACKAGE]);
    for message in [
        "ArtifactDigest",
        "CredentialMetadata",
        "DcSdJwtMetadata",
        "MsoMdocMetadata",
        "LegacyRegistrationBinding",
        "LegacyWrprcSemanticClaims",
        "LegacyServiceRegistrationLifecycle",
    ] {
        config = config.message_attribute(format!("{REGISTRATION_PACKAGE}.{message}"), SERIALIZE);
    }
    for field in [
        "national_register_reference_digest",
        "registration_snapshot_digest",
    ] {
        config = config.field_attribute(
            format!("{REGISTRATION_PACKAGE}.LegacyRegistrationBinding.{field}"),
            "#[serde(serialize_with = \"crate::legacy_json_bytes::serialize_sha256_octets\")]",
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
