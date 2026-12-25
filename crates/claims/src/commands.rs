// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! SDK-facing local claim commands backed by the core claim model.

use crate::projection::{map_claim_values_legacy, redact_claim_values_in_place};
use crate::{
    claim_value_from_json_slice, parse_claim_path, validate_claim_definition,
    validate_claim_payload, validate_disclosure, validate_registry, ClaimDefinition,
    ClaimPathEntry, ClaimType, ClaimValue, ClaimsError, ClaimsRegistry, DisclosureMode,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

include!("commands/generated/section_01_models_api.rs");

include!("commands/generated/section_01_result_api.rs");

include!("commands/generated/section_01_operations_api.rs");

fn define_claim_impl(definition: &ClaimDefinition) -> ClaimsValidationResult {
    validation_result(validate_claim_definition(definition))
}

fn get_claim_definition_impl<'a>(
    registry: &'a ClaimsRegistry,
    claim_id: &str,
) -> Result<&'a ClaimDefinition, ClaimsError> {
    registry
        .claims
        .get(claim_id)
        .ok_or(ClaimsError::UnknownClaim)
}

fn list_claim_definitions_impl(registry: &ClaimsRegistry) -> Vec<&ClaimDefinition> {
    registry.claims.values().collect()
}

fn validate_claims_registry_impl(registry: &ClaimsRegistry) -> ClaimsValidationResult {
    validation_result(validate_registry(registry))
}

fn validate_claims_json_slice_impl(
    registry: &ClaimsRegistry,
    payload_json: &[u8],
) -> ClaimsValidationResult {
    validation_result(
        claim_value_from_json_slice(payload_json)
            .and_then(|payload| validate_claim_payload(registry, &payload)),
    )
}

fn normalize_claims_json_slice_impl(input: &[u8]) -> Result<ClaimsNormalizeResult, ClaimsError> {
    let normalized = claim_value_from_json_slice(input)?;
    Ok(ClaimsNormalizeResult { normalized })
}

fn validate_claim_disclosure_impl(
    registry: &ClaimsRegistry,
    path: &str,
    mode: DisclosureMode,
) -> ClaimsValidationResult {
    validation_result(
        parse_claim_path(path).and_then(|_| validate_disclosure(registry, path, mode)),
    )
}

fn map_claims_json_impl(
    source: &[u8],
    mappings: &[ClaimMapping],
) -> Result<ClaimsMapResult, ClaimsError> {
    let source_value = claim_value_from_json_slice(source)?;
    let mapped = map_claim_values_legacy(&source_value, mappings)?;
    Ok(ClaimsMapResult { claims: mapped })
}

include!("commands/generated/section_01_providers_api.rs");

fn derive_claims_from_entries_impl<I>(entries: I) -> Result<ClaimsMapResult, ClaimsError>
where
    I: IntoIterator<Item = ClaimPathEntry>,
{
    let claims = crate::claim_value_from_path_entries(entries)?;
    Ok(ClaimsMapResult { claims })
}

fn compare_claims_json_impl(left: &[u8], right: &[u8]) -> Result<bool, ClaimsError> {
    let left = claim_value_from_json_slice(left)?;
    let right = claim_value_from_json_slice(right)?;
    Ok(left == right)
}

fn redact_claims_json_impl(
    payload: &[u8],
    redact_paths: &[String],
) -> Result<ClaimsRedactResult, ClaimsError> {
    let mut value = claim_value_from_json_slice(payload)?;
    redact_claim_values_in_place(&mut value, redact_paths)?;
    Ok(ClaimsRedactResult { claims: value })
}

fn classify_claim_sensitivity_impl(registry: &ClaimsRegistry) -> ClaimsSensitivityResult {
    let claims = registry
        .claims
        .values()
        .map(|definition| ClaimSensitivityClassification {
            claim_id: definition.claim_id.clone(),
            sensitivity: classify_definition(definition),
        })
        .collect();
    ClaimsSensitivityResult { claims }
}

fn localize_claims_impl(
    registry: &ClaimsRegistry,
    locale: &str,
) -> Result<ClaimsLocalizeResult, ClaimsError> {
    if !crate::authored::valid_locale(locale) {
        return Err(ClaimsError::InvalidInput(
            crate::ClaimsInvalidReason::InvalidClaimDisplayMetadata,
        ));
    }
    // Check the row count and identifier bounds before copying the locale for every claim.
    validate_registry(registry)?;
    let mut claims = Vec::new();
    claims
        .try_reserve_exact(registry.claims.len())
        .map_err(|_| display_limit())?;
    for definition in registry.claims.values() {
        claims.push(LocalizedClaimDisplay {
            claim_id: definition.claim_id.clone(),
            locale: locale.to_owned(),
            label: fallback_label(definition.claim_id.as_str())?,
        });
    }
    Ok(ClaimsLocalizeResult { claims })
}

fn display_limit() -> ClaimsError {
    ClaimsError::InvalidInput(crate::ClaimsInvalidReason::ClaimValueLimitExceeded)
}

fn validation_result(result: Result<(), ClaimsError>) -> ClaimsValidationResult {
    match result {
        Ok(()) => ClaimsValidationResult {
            valid: true,
            outcome: ClaimsCommandOutcome::Valid,
            errors: Vec::new(),
        },
        Err(error) => ClaimsValidationResult {
            valid: false,
            outcome: ClaimsCommandOutcome::Invalid,
            errors: vec![ClaimsCommandIssue { error }],
        },
    }
}

fn classify_definition(definition: &ClaimDefinition) -> ClaimSensitivity {
    let claim_id = definition.claim_id.as_str();
    if contains_any(
        claim_id,
        &["health", "biometric", "genetic", "religion", "ethnic"],
    ) {
        return ClaimSensitivity::SpecialCategory;
    }
    if contains_any(
        claim_id,
        &[
            "birth",
            "address",
            "passport",
            "license",
            "tax",
            "nationality",
            "email",
            "phone",
            "name",
            "family",
            "given",
        ],
    ) {
        return ClaimSensitivity::Sensitive;
    }
    match definition.claim_type {
        ClaimType::Object | ClaimType::Array | ClaimType::Bytes => ClaimSensitivity::Personal,
        ClaimType::Unspecified | ClaimType::Null => ClaimSensitivity::Low,
        _ => ClaimSensitivity::Personal,
    }
}

fn contains_any(value: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| value.contains(needle))
}

fn fallback_label(claim_id: &str) -> Result<String, ClaimsError> {
    let mut label = String::new();
    // Only ASCII separators and case change, so UTF-8 output never expands.
    label
        .try_reserve_exact(claim_id.len())
        .map_err(|_| display_limit())?;
    let mut capitalize_next = true;
    for character in claim_id.chars() {
        if matches!(character, '_' | '-' | '/') {
            label.push(' ');
            capitalize_next = true;
        } else {
            label.push(if capitalize_next {
                character.to_ascii_uppercase()
            } else {
                character
            });
            capitalize_next = false;
        }
    }
    Ok(label)
}
