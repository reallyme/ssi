// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(any(feature = "native", feature = "wasm"))]

use reallyme_ssi_proto::generated::proto::identity::eudi::{
    pid::v1::{
        normalized_pid_attribute::Value as PidValue, NormalizedNaturalPersonPid,
        NormalizedPidAttribute, PidAttributeId, PidAttributeSource, PidBirthMonthDay,
        PidNationalities,
    },
    v1::{EudiCalendarDate, EudiPidBirthPlace, EudiPidFormat, EudiPidSex},
};
use time::{format_description::well_known::Iso8601, Date};

use crate::{
    country::is_iso_3166_alpha_2,
    pid_claims::{
        claim_locations::Kind, valid_pid_text, validate_birth_place, validate_nationalities,
        MAX_PID_TEXT_CHARACTERS,
    },
    BirthPlace, ConformanceError, Result,
};

mod mdoc;
mod sd_jwt;

#[cfg(test)]
mod tests;

pub use mdoc::normalize_mdoc_pid;
pub use sd_jwt::normalize_sd_jwt_pid;

const INVALID: ConformanceError = ConformanceError::InvalidPidClaimEncoding;

fn normalized(format: EudiPidFormat) -> NormalizedNaturalPersonPid {
    NormalizedNaturalPersonPid::default().with_source_format(format)
}

fn attribute(
    id: PidAttributeId,
    source: PidAttributeSource,
    value: PidValue,
) -> NormalizedPidAttribute {
    let mut attribute = NormalizedPidAttribute::default()
        .with_identifier(id)
        .with_source(source);
    attribute.value = Some(value);
    attribute
}

fn text(value: &str) -> Result<PidValue> {
    if !valid_pid_text(value) {
        return Err(INVALID);
    }
    Ok(PidValue::Text(value.to_owned().into()))
}

fn country(value: &str) -> Result<PidValue> {
    if !is_iso_3166_alpha_2(value) {
        return Err(INVALID);
    }
    Ok(PidValue::Text(value.to_owned().into()))
}

fn address(value: &str) -> Result<PidValue> {
    // OIDC formatted addresses and street lines allow LF and CRLF. Retain the
    // authenticated line separators without accepting other control characters.
    if value.trim().is_empty()
        || value.chars().count() > MAX_PID_TEXT_CHARACTERS
        || value
            .chars()
            .any(|character| character.is_control() && !matches!(character, '\r' | '\n'))
        || value
            .split('\r')
            .skip(1)
            .any(|part| !part.starts_with('\n'))
    {
        return Err(INVALID);
    }
    Ok(PidValue::Text(value.to_owned().into()))
}

fn parse_date(value: &str) -> Result<Date> {
    if value.len() != 10 || !value.is_ascii() {
        return Err(INVALID);
    }
    Date::parse(value, &Iso8601::DATE).map_err(|_| INVALID)
}

fn calendar_date(value: &str) -> Result<PidValue> {
    project_calendar_date(parse_date(value)?)
}

fn sd_jwt_birth_date(value: &str) -> Result<PidValue> {
    let date = parse_date(value)?;
    if date.year() == 0 {
        // OpenID Connect reserves 0000 in birthdate to mean no asserted year.
        // A month/day value must not become a full calendar date or a timestamp.
        let value = PidBirthMonthDay::default()
            .with_month(u32::from(u8::from(date.month())))
            .with_day(u32::from(date.day()));
        return Ok(PidValue::BirthMonthDay(Box::new(value)));
    }
    project_calendar_date(date)
}

fn project_calendar_date(date: Date) -> Result<PidValue> {
    let year = u32::try_from(date.year()).map_err(|_| INVALID)?;
    if year == 0 {
        return Err(INVALID);
    }
    let value = EudiCalendarDate::default()
        .with_year(year)
        .with_month(u32::from(u8::from(date.month())))
        .with_day(u32::from(date.day()));
    Ok(PidValue::CalendarDate(Box::new(value)))
}

fn birth_place(place: BirthPlace<'_>) -> Result<PidValue> {
    validate_birth_place(&place)?;
    let mut result = Box::<EudiPidBirthPlace>::default();
    result.country = place.country.map(|text| text.to_owned().into());
    result.region = place.region.map(|text| text.to_owned().into());
    result.locality = place.locality.map(|text| text.to_owned().into());
    Ok(PidValue::BirthPlace(result))
}

fn nationalities(codes: &[&str]) -> Result<PidValue> {
    validate_nationalities(codes)?;
    let mut result = Box::<PidNationalities>::default();
    for code in codes {
        result.country_codes.push((*code).to_owned().into());
    }
    Ok(PidValue::Nationalities(result))
}

fn sex(value: u64) -> Result<PidValue> {
    let mapped = match value {
        0 => EudiPidSex::NotKnown,
        1 => EudiPidSex::Male,
        2 => EudiPidSex::Female,
        3 => EudiPidSex::Other,
        4 => EudiPidSex::Inter,
        5 => EudiPidSex::Diverse,
        6 => EudiPidSex::Open,
        9 => EudiPidSex::NotApplicable,
        _ => return Err(INVALID),
    };
    Ok(PidValue::Sex(mapped.into()))
}
