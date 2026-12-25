// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    pid_claims::{valid_calendar_date, valid_pid_text, validate_pid_claims},
    validate_attestation, AttestationCategory, AttestationFormat, CommonAttestationFacts,
    ConformanceError, FormatFacts, NaturalPersonPidClaims, Portrait, Result, EU_PID_MDOC_TYPE,
    EU_PID_SD_JWT_VCT,
};

const MANDATORY_FAMILY_NAME: u8 = 1 << 0;
const MANDATORY_GIVEN_NAME: u8 = 1 << 1;
const MANDATORY_BIRTH_DATE: u8 = 1 << 2;
const MANDATORY_BIRTH_PLACE: u8 = 1 << 3;
const MANDATORY_NATIONALITY: u8 = 1 << 4;
const MANDATORY_PORTRAIT: u8 = 1 << 5;
const ALL_MANDATORY_NATURAL_PID: u8 = MANDATORY_FAMILY_NAME
    | MANDATORY_GIVEN_NAME
    | MANDATORY_BIRTH_DATE
    | MANDATORY_BIRTH_PLACE
    | MANDATORY_NATIONALITY
    | MANDATORY_PORTRAIT;

include!("generated/pid_symbols_api.rs");
pub(crate) const ALL_OPTIONAL_NATURAL_PID: u16 = OPTIONAL_RESIDENT_ADDRESS
    | OPTIONAL_RESIDENT_COUNTRY
    | OPTIONAL_RESIDENT_STATE
    | OPTIONAL_RESIDENT_CITY
    | OPTIONAL_RESIDENT_POSTAL_CODE
    | OPTIONAL_RESIDENT_STREET
    | OPTIONAL_PERSONAL_ADMINISTRATIVE_NUMBER
    | OPTIONAL_FAMILY_NAME_BIRTH
    | OPTIONAL_GIVEN_NAME_BIRTH
    | OPTIONAL_SEX
    | OPTIONAL_EMAIL
    | OPTIONAL_MOBILE_PHONE_NUMBER;

include!("generated/pid_models_api.rs");

include!("generated/pid_methods_api.rs");

impl NaturalPersonPidFacts<'_> {
    const fn all_mandatory_mask_impl() -> u8 {
        ALL_MANDATORY_NATURAL_PID
    }
}

include!("generated/pid_operations_api.rs");

fn validate_legal_person_pid_impl(pid: &LegalPersonPidFacts<'_>) -> Result<()> {
    if !valid_pid_text(pid.claims.current_legal_name)
        || !valid_legal_identifier(pid.claims.cross_border_identifier)
    {
        return Err(ConformanceError::MissingMandatoryPidClaim);
    }
    if pid
        .claims
        .current_address
        .is_some_and(|value| !valid_pid_text(value))
        || [
            pid.claims.vat_registration_number,
            pid.claims.tax_reference_number,
            pid.claims.european_unique_identifier,
            pid.claims.legal_entity_identifier,
            pid.claims.eori,
            pid.claims.excise_number,
        ]
        .into_iter()
        .flatten()
        .any(|value| !valid_legal_identifier(value))
    {
        return Err(ConformanceError::InvalidPidClaimEncoding);
    }
    validate_provider_metadata(&pid.provider_metadata)
}

fn valid_legal_identifier(value: &str) -> bool {
    const MAX_LEGAL_IDENTIFIER_BYTES: usize = 128;
    !value.is_empty()
        && value.len() <= MAX_LEGAL_IDENTIFIER_BYTES
        && value.trim() == value
        && value.chars().all(|character| {
            character.is_ascii_alphanumeric()
                || matches!(character, '.' | '-' | '_' | '/' | ':' | '+' | ' ')
        })
}

fn validate_natural_person_pid_impl(
    common: &CommonAttestationFacts<'_>,
    format: &FormatFacts<'_>,
    pid: &NaturalPersonPidFacts<'_>,
) -> Result<()> {
    if !matches!(common.category, AttestationCategory::NaturalPersonPid) {
        return Err(ConformanceError::InvalidAttestationType);
    }

    validate_attestation(common, format)?;
    validate_pid_type(common, format)?;

    let optional_present =
        validate_pid_claims(common.format, &pid.claims, pid.portrait_opt_out_authorized)?;
    validate_provider_metadata(&pid.provider_metadata)?;
    // Before 11 August 2028 the Annex permits an absent portrait. If one
    // is issued, including an authorized empty value, it must be disclosable.
    let required_disclosures = if matches!(pid.claims.portrait, Portrait::Absent) {
        ALL_MANDATORY_NATURAL_PID & !MANDATORY_PORTRAIT
    } else {
        ALL_MANDATORY_NATURAL_PID
    };
    if pid.mandatory_disclosable & required_disclosures != required_disclosures
        || pid.mandatory_disclosable & !ALL_MANDATORY_NATURAL_PID != 0
        || optional_present & !pid.optional_disclosable != 0
        || pid.optional_disclosable & !ALL_OPTIONAL_NATURAL_PID != 0
    {
        return Err(ConformanceError::InvalidPidSelectiveDisclosure);
    }

    Ok(())
}

fn validate_provider_metadata(metadata: &PidProviderMetadata<'_>) -> Result<()> {
    if !valid_pid_text(metadata.issuing_authority)
        || !crate::country::is_iso_3166_alpha_2(metadata.issuing_country)
        || metadata
            .document_number
            .is_some_and(|value| !valid_pid_text(value))
        || metadata
            .issuing_jurisdiction
            .is_some_and(|value| !valid_issuing_jurisdiction(value, metadata.issuing_country))
        || metadata
            .expiry_date
            .is_some_and(|date| !valid_calendar_date(date))
        || metadata
            .issuance_date
            .is_some_and(|date| !valid_calendar_date(date))
        || matches!(
            (metadata.issuance_date, metadata.expiry_date),
            (Some(issued), Some(expires)) if issued > expires
        )
    {
        Err(ConformanceError::InvalidPidMetadata)
    } else {
        Ok(())
    }
}

fn valid_issuing_jurisdiction(value: &str, issuing_country: &str) -> bool {
    let Some((country, subdivision)) = value.split_once('-') else {
        return false;
    };
    country == issuing_country
        && !subdivision.is_empty()
        && subdivision.len() <= 3
        && subdivision
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
}

fn validate_pid_type(common: &CommonAttestationFacts<'_>, format: &FormatFacts<'_>) -> Result<()> {
    match (common.format, format) {
        (AttestationFormat::SdJwtVc, FormatFacts::SdJwt(facts))
            if common.type_identifier == EU_PID_SD_JWT_VCT && facts.vct == EU_PID_SD_JWT_VCT =>
        {
            Ok(())
        }
        (AttestationFormat::IsoMdoc, FormatFacts::Mdoc(facts))
            if common.type_identifier == EU_PID_MDOC_TYPE
                && facts.doc_type == EU_PID_MDOC_TYPE
                && facts.namespace == EU_PID_MDOC_TYPE =>
        {
            Ok(())
        }
        _ => Err(ConformanceError::InvalidAttestationType),
    }
}
