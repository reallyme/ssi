// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use time::{Date, Month, OffsetDateTime, PrimitiveDateTime, Time};

use super::{Reason, Result};

const GENERALIZED_TIME_WHOLE_SECONDS: usize = 14;
const DECIMAL_NANOSECOND_DIGITS: u32 = 9;
const MAX_GENERATION_TIME_BYTES: usize = 25;

pub(super) fn parse_generation_time(value: &[u8]) -> Result<OffsetDateTime> {
    if value.len() > MAX_GENERATION_TIME_BYTES {
        return Err(Reason::InvalidGenerationTime.into());
    }
    let value = core::str::from_utf8(value).map_err(|_| Reason::InvalidGenerationTime)?;
    let components = value
        .strip_suffix('Z')
        .ok_or(Reason::InvalidGenerationTime)?;
    let whole = components
        .get(..GENERALIZED_TIME_WHOLE_SECONDS)
        .ok_or(Reason::InvalidGenerationTime)?;
    let tail = components
        .get(GENERALIZED_TIME_WHOLE_SECONDS..)
        .ok_or(Reason::InvalidGenerationTime)?;
    if !whole.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Reason::InvalidGenerationTime.into());
    }
    let nanos = if tail.is_empty() {
        0
    } else {
        parse_fraction(tail)?
    };
    let year = decimal(whole.get(..4))?;
    let month = Month::try_from(decimal::<u8>(whole.get(4..6))?)
        .map_err(|_| Reason::InvalidGenerationTime)?;
    let date = Date::from_calendar_date(year, month, decimal(whole.get(6..8))?)
        .map_err(|_| Reason::InvalidGenerationTime)?;
    let time = Time::from_hms_nano(
        decimal(whole.get(8..10))?,
        decimal(whole.get(10..12))?,
        decimal(whole.get(12..14))?,
        nanos,
    )
    .map_err(|_| Reason::InvalidGenerationTime)?;
    Ok(PrimitiveDateTime::new(date, time).assume_utc())
}

fn decimal<T: core::str::FromStr>(value: Option<&str>) -> Result<T> {
    value
        .ok_or(Reason::InvalidGenerationTime)?
        .parse::<T>()
        .map_err(|_| Reason::InvalidGenerationTime.into())
}

fn parse_fraction(value: &str) -> Result<u32> {
    let digits = value
        .strip_prefix('.')
        .ok_or(Reason::InvalidGenerationTime)?;
    // RFC 3161 GeneralizedTime omits trailing zeroes in the fractional part.
    if digits.is_empty()
        || digits.ends_with('0')
        || !digits.bytes().all(|digit| digit.is_ascii_digit())
    {
        return Err(Reason::InvalidGenerationTime.into());
    }
    let count = u32::try_from(digits.len()).map_err(|_| Reason::InvalidGenerationTime)?;
    let places = DECIMAL_NANOSECOND_DIGITS
        .checked_sub(count)
        .ok_or(Reason::InvalidGenerationTime)?;
    let multiplier = 10_u32
        .checked_pow(places)
        .ok_or(Reason::InvalidGenerationTime)?;
    decimal::<u32>(Some(digits))?
        .checked_mul(multiplier)
        .ok_or_else(|| Reason::InvalidGenerationTime.into())
}
