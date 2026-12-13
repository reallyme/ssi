// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::HashSet;

use oxixml_langtag::LanguageTag;
use reallyme_ssi_proto::generated::proto::identity::credential::{
    authored::v1::{
        credential_format_mapping::Target, json_claim_selector::Selector, AuthoredClaimDefinition,
        ClaimDisplayMetadata, ClaimSensitivity, CredentialFormatMapping, JsonClaimLocation,
    },
    v1::ClaimType,
};

use crate::{
    is_valid_claim_id, ClaimsError, ClaimsInvalidReason, MAX_CLAIM_ID_BYTES, MAX_CLAIM_PATH_DEPTH,
    MAX_CLAIM_PATH_SEGMENT_BYTES,
};

const MAX_QUALIFIED_IDENTIFIER_BYTES: usize = 256;
const MAX_LOCALE_BYTES: usize = 64;
const MAX_DISPLAY_LABEL_BYTES: usize = 256;
const MAX_DISPLAY_DESCRIPTION_BYTES: usize = 1024;
const MAX_DISPLAY_ENTRIES: usize = 32;
const MAX_FORMAT_MAPPINGS: usize = 32;

/// Validate a generated semantic claim catalog definition.
///
/// Namespace, claim type, and sensitivity must be supplied by the author.
/// Display entries and mappings may be omitted independently. Validation keeps
/// the original text, order, and location selectors intact.
///
/// # Errors
///
/// Returns a typed error for a missing or malformed field, unknown enum value,
/// duplicate locale or format and profile pair, or excessive metadata.
pub fn validate_authored_claim_definition(
    definition: &AuthoredClaimDefinition,
) -> Result<(), ClaimsError> {
    use ClaimsInvalidReason as Reason;

    let identifier: &str = definition.identifier.as_ref();
    if identifier.len() > MAX_CLAIM_ID_BYTES {
        return Err(ClaimsError::InvalidInput(Reason::ClaimIdTooLong));
    }
    if identifier.trim().is_empty() {
        return Err(ClaimsError::InvalidInput(Reason::EmptyClaimId));
    }
    if !is_valid_claim_id(identifier) {
        return Err(ClaimsError::InvalidInput(Reason::InvalidClaimPath));
    }
    if matches!(
        definition.value_type.as_known(),
        None | Some(ClaimType::CLAIM_TYPE_UNSPECIFIED)
    ) {
        return Err(ClaimsError::InvalidInput(Reason::InvalidClaimType));
    }
    if !valid_qualified_identifier(definition.namespace.as_ref()) {
        return Err(ClaimsError::InvalidInput(Reason::InvalidClaimNamespace));
    }
    if matches!(
        definition.sensitivity.as_known(),
        None | Some(ClaimSensitivity::CLAIM_SENSITIVITY_UNSPECIFIED)
    ) {
        return Err(ClaimsError::InvalidInput(Reason::InvalidClaimSensitivity));
    }

    if definition.credential_format_mappings.len() > MAX_FORMAT_MAPPINGS {
        return Err(ClaimsError::InvalidInput(
            Reason::AuthoredClaimMetadataLimitExceeded,
        ));
    }
    validate_display(&definition.display_metadata)?;
    validate_mappings(&definition.credential_format_mappings)
}

/// Find the authored display entry for an exact, case-insensitive language tag.
///
/// Returns `Ok(None)` when the definition has no entry for that tag. The
/// returned entry preserves its authored spelling and text.
///
/// # Errors
///
/// Returns a typed error for a malformed locale, invalid or duplicate entries,
/// or excessive display metadata.
pub fn find_authored_claim_display<'a>(
    definition: &'a AuthoredClaimDefinition,
    locale: &str,
) -> Result<Option<&'a ClaimDisplayMetadata>, ClaimsError> {
    if !valid_locale(locale) {
        return Err(ClaimsError::InvalidInput(
            ClaimsInvalidReason::InvalidClaimDisplayMetadata,
        ));
    }
    validate_display(&definition.display_metadata)?;
    Ok(definition
        .display_metadata
        .iter()
        .find(|entry| entry.locale.as_str().eq_ignore_ascii_case(locale)))
}

fn validate_display(entries: &[ClaimDisplayMetadata]) -> Result<(), ClaimsError> {
    if entries.len() > MAX_DISPLAY_ENTRIES {
        return Err(ClaimsError::InvalidInput(
            ClaimsInvalidReason::AuthoredClaimMetadataLimitExceeded,
        ));
    }
    for (index, entry) in entries.iter().enumerate() {
        let locale: &str = entry.locale.as_ref();
        // Matching uses the complete language tag, case insensitively. This
        // allows separate entries for a language and its regional variants.
        if !valid_locale(locale)
            || !valid_text(entry.label.as_ref(), MAX_DISPLAY_LABEL_BYTES)
            || entry
                .description
                .as_ref()
                .is_some_and(|text| !valid_text(text.as_ref(), MAX_DISPLAY_DESCRIPTION_BYTES))
            || entries
                .iter()
                .take(index)
                .any(|other| other.locale.as_str().eq_ignore_ascii_case(locale))
        {
            return Err(ClaimsError::InvalidInput(
                ClaimsInvalidReason::InvalidClaimDisplayMetadata,
            ));
        }
    }
    Ok(())
}

fn valid_locale(locale: &str) -> bool {
    locale.len() <= MAX_LOCALE_BYTES && LanguageTag::parse(locale).is_ok()
}

fn validate_mappings(mappings: &[CredentialFormatMapping]) -> Result<(), ClaimsError> {
    let error = ClaimsError::InvalidInput(ClaimsInvalidReason::InvalidCredentialFormatMapping);
    let mut seen = HashSet::with_capacity(mappings.len());
    for mapping in mappings {
        let profile: &str = mapping.profile_id.as_ref();
        let target = mapping.target.as_ref().ok_or(error)?;
        if !valid_qualified_identifier(profile)
            || !valid_location(target)
            || !seen.insert((core::mem::discriminant(target), profile))
        {
            return Err(error);
        }
    }
    Ok(())
}

fn valid_location(target: &Target) -> bool {
    match target {
        Target::SdJwtVc(path)
        | Target::JwtVcJson(path)
        | Target::JwtVcJsonLd(path)
        | Target::LdpVc(path) => valid_json_location(path),
        Target::MsoMdoc(location) => {
            valid_qualified_identifier(location.namespace.as_ref())
                && valid_text(
                    location.element_identifier.as_ref(),
                    MAX_CLAIM_PATH_SEGMENT_BYTES,
                )
        }
    }
}

fn valid_json_location(path: &JsonClaimLocation) -> bool {
    // Every decoded credential in these formats has an object root. Subsequent
    // selectors can address arrays without overloading numeric member names.
    path.segments.len() <= MAX_CLAIM_PATH_DEPTH
        && path
            .segments
            .first()
            .is_some_and(|first| matches!(first.selector, Some(Selector::Member(_))))
        && path.segments.iter().all(|segment| match &segment.selector {
            Some(Selector::Member(member)) => member.as_str().len() <= MAX_CLAIM_PATH_SEGMENT_BYTES,
            Some(Selector::ArrayIndex(_)) => true,
            None => false,
        })
}

fn valid_qualified_identifier(identifier: &str) -> bool {
    !identifier.is_empty()
        && identifier.len() <= MAX_QUALIFIED_IDENTIFIER_BYTES
        && identifier.bytes().all(|byte| byte.is_ascii_graphic())
}

fn valid_text(text: &str, max_bytes: usize) -> bool {
    text.len() <= max_bytes && !text.trim().is_empty() && !text.chars().any(char::is_control)
}
