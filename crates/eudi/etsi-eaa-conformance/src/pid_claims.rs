// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use email_address::EmailAddress;
use reallyme_codec::base64::{base64_to_bytes_with_limits, bytes_to_base64, Base64DecodeLimits};
use zeroize::Zeroizing;

pub(crate) mod claim_locations;

use crate::{
    country::is_iso_3166_alpha_2, AttestationFormat, CalendarDate, ConformanceError, Result,
    OPTIONAL_EMAIL, OPTIONAL_FAMILY_NAME_BIRTH, OPTIONAL_GIVEN_NAME_BIRTH,
    OPTIONAL_MOBILE_PHONE_NUMBER, OPTIONAL_PERSONAL_ADMINISTRATIVE_NUMBER,
    OPTIONAL_RESIDENT_ADDRESS, OPTIONAL_RESIDENT_CITY, OPTIONAL_RESIDENT_COUNTRY,
    OPTIONAL_RESIDENT_POSTAL_CODE, OPTIONAL_RESIDENT_STATE, OPTIONAL_RESIDENT_STREET, OPTIONAL_SEX,
};

pub(crate) const MAX_PID_TEXT_CHARACTERS: usize = 150;
pub(crate) const MAX_NATIONALITIES: usize = 32;
// These are local admission budgets, not image-size requirements from the PID
// rulebook. The encoded budget is padded Base64 for a 10 MiB JPEG, without its
// data-URL prefix; mdoc carries the JPEG directly as a CBOR byte string.
const MAX_PORTRAIT_BYTES: usize = 10 * 1024 * 1024;
const MAX_PORTRAIT_BASE64_BYTES: usize = 13_981_016;
const JPEG_START: [u8; 2] = [0xff, 0xd8];
const JPEG_END: [u8; 2] = [0xff, 0xd9];
const SD_JWT_JPEG_DATA_URL_PREFIX: &str = "data:image/jpeg;base64,";
pub(crate) const PORTRAIT_APPLICABILITY_DATE: CalendarDate = CalendarDate {
    year: 2028,
    month: 8,
    day: 11,
};

include!("generated/pid_claims_models_api.rs");

include!("generated/pid_claims_domain_api.rs");

include!("generated/pid_claims_methods_api.rs");

impl OptionalNaturalPersonPidClaims<'_> {
    const fn empty_impl() -> Self {
        Self {
            resident_address: None,
            resident_country: None,
            resident_state: None,
            resident_city: None,
            resident_postal_code: None,
            resident_street: None,
            personal_administrative_number: None,
            family_name_birth: None,
            given_name_birth: None,
            sex: None,
            email: None,
            mobile_phone_number: None,
        }
    }

    pub(crate) fn presence_mask(&self) -> u16 {
        let mut mask = 0_u16;
        set_when_present(&mut mask, OPTIONAL_RESIDENT_ADDRESS, self.resident_address);
        set_when_present(&mut mask, OPTIONAL_RESIDENT_COUNTRY, self.resident_country);
        set_when_present(&mut mask, OPTIONAL_RESIDENT_STATE, self.resident_state);
        set_when_present(&mut mask, OPTIONAL_RESIDENT_CITY, self.resident_city);
        set_when_present(
            &mut mask,
            OPTIONAL_RESIDENT_POSTAL_CODE,
            self.resident_postal_code,
        );
        set_when_present(&mut mask, OPTIONAL_RESIDENT_STREET, self.resident_street);
        set_when_present(
            &mut mask,
            OPTIONAL_PERSONAL_ADMINISTRATIVE_NUMBER,
            self.personal_administrative_number,
        );
        set_when_present(
            &mut mask,
            OPTIONAL_FAMILY_NAME_BIRTH,
            self.family_name_birth,
        );
        set_when_present(&mut mask, OPTIONAL_GIVEN_NAME_BIRTH, self.given_name_birth);
        if self.sex.is_some() {
            mask |= OPTIONAL_SEX;
        }
        set_when_present(&mut mask, OPTIONAL_EMAIL, self.email);
        set_when_present(
            &mut mask,
            OPTIONAL_MOBILE_PHONE_NUMBER,
            self.mobile_phone_number,
        );
        mask
    }
}

pub(crate) fn validate_pid_claims(
    format: AttestationFormat,
    claims: &NaturalPersonPidClaims<'_>,
    portrait_opt_out_authorized: bool,
) -> Result<u16> {
    if !valid_pid_text(claims.family_name) || !valid_pid_text(claims.given_name) {
        return Err(ConformanceError::MissingMandatoryPidClaim);
    }
    if !valid_birth_date(format, claims.birth_date) {
        return Err(ConformanceError::InvalidPidClaimEncoding);
    }
    validate_birth_place(&claims.birth_place)?;
    validate_nationalities(claims.nationalities)?;
    validate_portrait(
        format,
        &claims.portrait,
        claims.assessment_date,
        portrait_opt_out_authorized,
    )?;
    validate_optional_claims(&claims.optional)?;
    Ok(claims.optional.presence_mask())
}

pub(crate) fn valid_pid_text(value: &str) -> bool {
    !value.is_empty()
        && value.trim() == value
        && value.chars().count() <= MAX_PID_TEXT_CHARACTERS
        && !value.chars().any(char::is_control)
}

pub(crate) fn valid_calendar_date(date: CalendarDate) -> bool {
    date.year != 0 && valid_month_day(date)
}

fn valid_birth_date(format: AttestationFormat, date: CalendarDate) -> bool {
    if date.year == 0 && format == AttestationFormat::SdJwtVc {
        // OIDC permits an unasserted year. February 29 is possible in that case.
        valid_month_day(date)
    } else {
        valid_calendar_date(date)
    }
}

fn valid_month_day(date: CalendarDate) -> bool {
    let leap_year = date.year.is_multiple_of(4)
        && (!date.year.is_multiple_of(100) || date.year.is_multiple_of(400));
    let maximum_day = match date.month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap_year => 29,
        2 => 28,
        _ => return false,
    };
    date.day != 0 && date.day <= maximum_day
}

pub(crate) fn validate_birth_place(place: &BirthPlace<'_>) -> Result<()> {
    if place.country.is_none() && place.region.is_none() && place.locality.is_none() {
        return Err(ConformanceError::InvalidPidClaimEncoding);
    }
    if place
        .country
        .is_some_and(|country| !is_iso_3166_alpha_2(country))
        || place.region.is_some_and(|value| !valid_pid_text(value))
        || place.locality.is_some_and(|value| !valid_pid_text(value))
    {
        return Err(ConformanceError::InvalidPidClaimEncoding);
    }
    Ok(())
}

pub(crate) fn validate_nationalities(nationalities: &[&str]) -> Result<()> {
    if nationalities.is_empty() || nationalities.len() > MAX_NATIONALITIES {
        return Err(ConformanceError::InvalidPidClaimEncoding);
    }
    for (index, nationality) in nationalities.iter().enumerate() {
        let valid_code = is_iso_3166_alpha_2(nationality) || matches!(*nationality, "QU" | "QS");
        let duplicated = nationalities
            .iter()
            .take(index)
            .any(|existing| existing == nationality);
        if !valid_code || duplicated {
            return Err(ConformanceError::InvalidPidClaimEncoding);
        }
    }
    Ok(())
}

fn validate_optional_claims(claims: &OptionalNaturalPersonPidClaims<'_>) -> Result<()> {
    let text_values = [
        claims.resident_address,
        claims.resident_state,
        claims.resident_city,
        claims.resident_postal_code,
        claims.resident_street,
        claims.personal_administrative_number,
        claims.family_name_birth,
        claims.given_name_birth,
    ];
    if text_values
        .into_iter()
        .flatten()
        .any(|value| !valid_pid_text(value))
        || claims
            .resident_country
            .is_some_and(|country| !is_iso_3166_alpha_2(country))
        || claims
            .email
            .is_some_and(|email| !valid_pid_text(email) || !EmailAddress::is_valid(email))
        || claims
            .mobile_phone_number
            .is_some_and(|number| !valid_mobile_number(number))
    {
        return Err(ConformanceError::InvalidPidClaimEncoding);
    }
    Ok(())
}

fn valid_mobile_number(value: &str) -> bool {
    let Some(digits) = value.strip_prefix('+') else {
        return false;
    };
    !digits.is_empty()
        && value.len() <= MAX_PID_TEXT_CHARACTERS
        && digits.bytes().all(|byte| byte.is_ascii_digit())
}

fn validate_portrait(
    format: AttestationFormat,
    portrait: &Portrait<'_>,
    assessment_date: CalendarDate,
    portrait_opt_out_authorized: bool,
) -> Result<()> {
    if !valid_calendar_date(assessment_date) {
        return Err(ConformanceError::InvalidPidPortrait);
    }
    match (format, portrait) {
        (_, Portrait::Absent) if assessment_date < PORTRAIT_APPLICABILITY_DATE => Ok(()),
        (_, Portrait::Absent) => Err(ConformanceError::MissingMandatoryPidClaim),
        (AttestationFormat::IsoMdoc, Portrait::MdocJpeg { bytes, quality })
            if valid_jpeg_bytes(bytes) && valid_portrait_quality(*quality, assessment_date) =>
        {
            Ok(())
        }
        (AttestationFormat::SdJwtVc, Portrait::SdJwtJpegDataUrl { value, quality })
            if valid_jpeg_data_url(value) && valid_portrait_quality(*quality, assessment_date) =>
        {
            Ok(())
        }
        (_, Portrait::OptedOutEmpty) if portrait_opt_out_authorized => Ok(()),
        _ => Err(ConformanceError::InvalidPidPortrait),
    }
}

fn valid_portrait_quality(profile: PortraitQualityProfile, assessment_date: CalendarDate) -> bool {
    assessment_date < PORTRAIT_APPLICABILITY_DATE
        || matches!(
            profile,
            PortraitQualityProfile::Iso39794_5 | PortraitQualityProfile::LegacyIso19794_5
        )
}

pub(crate) fn valid_jpeg_bytes(bytes: &[u8]) -> bool {
    bytes.len() >= 4
        && bytes.len() <= MAX_PORTRAIT_BYTES
        && bytes.starts_with(&JPEG_START)
        && bytes.ends_with(&JPEG_END)
}

pub(crate) fn valid_jpeg_data_url(value: &str) -> bool {
    let Some(encoded) = value.strip_prefix(SD_JWT_JPEG_DATA_URL_PREFIX) else {
        return false;
    };
    let Some(decoded) = inspect_canonical_base64(encoded) else {
        return false;
    };
    decoded.length >= 4 && decoded.first == JPEG_START && decoded.last == JPEG_END
}

struct DecodedBase64Edges {
    length: usize,
    first: [u8; 2],
    last: [u8; 2],
}

// Keep portrait validation streaming within the shared decoder's resource
// budget. Quartet-aligned chunks preserve the 10 MiB portrait admission limit
// without retaining a second full decoded portrait in memory.
const PORTRAIT_BASE64_CHUNK_BYTES: usize = 65_536;

fn inspect_canonical_base64(encoded: &str) -> Option<DecodedBase64Edges> {
    if encoded.is_empty()
        || encoded.len() > MAX_PORTRAIT_BASE64_BYTES
        || !encoded.len().is_multiple_of(4)
    {
        return None;
    }
    let mut length = 0_usize;
    let mut first = [0; 2];
    let mut last = [0; 2];
    let mut consumed = 0_usize;
    let mut limits = Base64DecodeLimits {
        encoded_input_bytes: Some(u64::try_from(PORTRAIT_BASE64_CHUNK_BYTES).ok()?),
        decoded_output_bytes: None,
    };
    for chunk in encoded.as_bytes().chunks(PORTRAIT_BASE64_CHUNK_BYTES) {
        consumed = consumed.checked_add(chunk.len())?;
        let text = core::str::from_utf8(chunk).ok()?;
        if consumed != encoded.len() && text.contains('=') {
            return None;
        }
        // Enforce the remaining whole-portrait output budget before allocating
        // the next bounded chunk, including the final padded quantum.
        limits.decoded_output_bytes =
            Some(u64::try_from(MAX_PORTRAIT_BYTES.checked_sub(length)?).ok()?);
        let decoded = base64_to_bytes_with_limits(text, &limits).ok()?;
        let canonical = Zeroizing::new(bytes_to_base64(&decoded));
        if canonical.as_str() != text {
            return None;
        }
        for byte in decoded.iter().copied() {
            if let Some(slot) = first.get_mut(length) {
                *slot = byte;
            }
            let [_, previous] = last;
            last = [previous, byte];
            length = length.checked_add(1)?;
            if length > MAX_PORTRAIT_BYTES {
                return None;
            }
        }
    }
    Some(DecodedBase64Edges {
        length,
        first,
        last,
    })
}

fn set_when_present(mask: &mut u16, bit: u16, value: Option<&str>) {
    if value.is_some() {
        *mask |= bit;
    }
}

#[cfg(test)]
#[path = "pid_portrait_tests.rs"]
mod portrait_tests;
