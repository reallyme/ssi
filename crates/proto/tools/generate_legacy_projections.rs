// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Generates the legacy JSON projections from the Buf descriptor set.

const SCHEMAS: [&str; 6] = [
    "identity/credential/legacy/v1/commitment_value.proto",
    "identity/credential/legacy/v1/disclosure_item.proto",
    "identity/did/attestation/legacy/v1/core_attestation.proto",
    "identity/did/validation/legacy/v1/diagnostic.proto",
    "identity/presentation/policy/legacy/v1/disclosure_policy.proto",
    "identity/trust/revocation/legacy/v1/revocation.proto",
];
const ATTESTATION_PACKAGE: &str = ".identity.did.attestation.legacy.v1";
const CREDENTIAL_PACKAGE: &str = ".identity.credential.legacy.v1";
const DIAGNOSTIC_PACKAGE: &str = ".identity.did.validation.legacy.v1";
const POLICY_PACKAGE: &str = ".identity.presentation.policy.legacy.v1";
const REVOCATION_PACKAGE: &str = ".identity.trust.revocation.legacy.v1";
const MESSAGE: &str = ".identity.credential.legacy.v1.LegacyCommitmentValue";
const SERDE: &str = "#[derive(::serde::Serialize, ::serde::Deserialize)]";

#[derive(Debug)]
enum GenerationError {
    InvalidArguments,
    GenerateBindings,
}

fn main() -> Result<(), GenerationError> {
    let mut arguments = std::env::args_os().skip(1);
    let (Some(descriptor), Some(output), None) =
        (arguments.next(), arguments.next(), arguments.next())
    else {
        return Err(GenerationError::InvalidArguments);
    };

    // These compatibility projections use the original Serde field names,
    // preserve explicit nulls, and represent integers as JSON numbers.
    buffa_build::Config::new()
        .descriptor_set(descriptor)
        .files(&SCHEMAS)
        .out_dir(output)
        .preserve_unknown_fields(false)
        .generate_json(false)
        .zeroize_in(&[
            CREDENTIAL_PACKAGE, ATTESTATION_PACKAGE, DIAGNOSTIC_PACKAGE, POLICY_PACKAGE, REVOCATION_PACKAGE,
        ])
        .borrowed_views_only_in(&[
            CREDENTIAL_PACKAGE, ATTESTATION_PACKAGE, DIAGNOSTIC_PACKAGE, POLICY_PACKAGE, REVOCATION_PACKAGE,
        ])
        .emit_custom_type_impls(false)
        .string_type_custom_in("::buffa_types::sensitive::SecretString", &[CREDENTIAL_PACKAGE])
        .string_type_custom_in(
            "crate::GuardedJsonString",
            &[ATTESTATION_PACKAGE, DIAGNOSTIC_PACKAGE, POLICY_PACKAGE],
        )
        .string_type_custom_in(
            "crate::GuardedJsonLabel",
            &[
                ".identity.did.validation.legacy.v1.LegacyDidValidationIssue.code",
                ".identity.did.validation.legacy.v1.LegacyDidValidationIssue.location",
                ".identity.presentation.policy.legacy.v1.LegacyVpPolicy.allowed_issuer_algorithms",
                ".identity.presentation.policy.legacy.v1.LegacyVpPolicy.allowed_holder_algorithms",
                ".identity.presentation.policy.legacy.v1.LegacyRequiredClaim.mode",
                REVOCATION_PACKAGE,
            ],
        )
        .bytes_type_custom_in("crate::CommitmentJsonValue", &[MESSAGE])
        .bytes_type_custom_in(
            "crate::GuardedBytes",
            &[".identity.presentation.policy.legacy.v1.LegacyPredicateOctets"],
        )
        .type_attribute(MESSAGE, "#[derive(::serde::Serialize)]")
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
            "#[serde(serialize_with = \"crate::legacy_policy_operand::serialize_octets\", deserialize_with = \"crate::legacy_policy_operand::deserialize_octets\")]",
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
        .message_attribute(REVOCATION_PACKAGE, SERDE)
        .field_attribute(
            ".identity.trust.revocation.legacy.v1.LegacyOcspPolicy.max_age_secs",
            "#[serde(skip_serializing_if = \"Option::is_none\")]",
        )
        .field_attribute(
            ".identity.trust.revocation.legacy.v1.LegacyRevocationEvidenceMeta.expires_at_unix",
            "#[serde(skip_serializing_if = \"Option::is_none\")]",
        )
        .compile()
        .map_err(|_| GenerationError::GenerateBindings)
}
