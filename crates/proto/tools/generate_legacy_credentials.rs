// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Generates the legacy credential projections from the Buf descriptor set.

const SCHEMAS: [&str; 2] = [
    "identity/credential/legacy/v1/commitment_value.proto",
    "identity/credential/legacy/v1/disclosure_item.proto",
];
const PACKAGE: &str = ".identity.credential.legacy.v1";
const MESSAGE: &str = ".identity.credential.legacy.v1.LegacyCommitmentValue";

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

    // ProtoJSON gives bytes base64 spelling and treats null as absence.
    // This existing commitment hashes embedded JSON with exact integers.
    buffa_build::Config::new()
        .descriptor_set(descriptor)
        .files(&SCHEMAS)
        .out_dir(output)
        .preserve_unknown_fields(false)
        .generate_json(false)
        .zeroize_in(&[PACKAGE])
        .borrowed_views_only_in(&[PACKAGE])
        .emit_custom_type_impls(false)
        .string_type_custom_in("::buffa_types::sensitive::SecretString", &[PACKAGE])
        .bytes_type_custom_in("crate::CommitmentJsonValue", &[MESSAGE])
        .type_attribute(MESSAGE, "#[derive(::serde::Serialize)]")
        .field_attribute(
            ".identity.credential.legacy.v1.LegacyCommitmentValue.t",
            "#[serde(serialize_with = \"::buffa::json_helpers::string_policy::serialize\")]",
        )
        .type_attribute(
            ".identity.credential.legacy.v1.LegacyDisclosureItem",
            "#[derive(::serde::Serialize, ::serde::Deserialize)]",
        )
        .type_attribute(
            ".identity.credential.legacy.v1.LegacyDisclosurePathNode",
            "#[derive(::serde::Serialize, ::serde::Deserialize)] #[serde(transparent)]",
        )
        .field_attribute(
            ".identity.credential.legacy.v1.LegacyDisclosureItem.claim_path",
            "#[serde(serialize_with = \"::buffa::json_helpers::string_policy::serialize\", deserialize_with = \"crate::deserialize_legacy_claim_path\")]",
        )
        .compile()
        .map_err(|_| GenerationError::GenerateBindings)
}
