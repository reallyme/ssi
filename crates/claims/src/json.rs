// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::MAX_CLAIM_STRING_BYTES;
use crate::{
    ClaimDecimal, ClaimValue, ClaimsError, ClaimsInvalidReason, MAX_CLAIM_ARRAY_ITEMS,
    MAX_CLAIM_OBJECT_PROPERTIES, MAX_CLAIM_VALUE_DEPTH,
};
use reallyme_codec::json::{decode, CodecJsonLimits, CodecJsonValue};
use reallyme_codec_proto::generated::proto::reallyme::codec::v1::codec_json_value::Kind;
use std::collections::BTreeMap;

include!("generated/json_operations_api.rs");

// Input bytes are admitted by the guarded Codec reader before constructing
// claim owners. Its aggregate byte, node and work budgets also apply to
// documents whose individual strings and containers all fit the profile.
fn claim_value_from_json_slice_impl(input: &[u8]) -> Result<ClaimValue, ClaimsError> {
    let limit = ClaimsError::InvalidInput(ClaimsInvalidReason::ClaimValueLimitExceeded);
    let entries = MAX_CLAIM_ARRAY_ITEMS.max(MAX_CLAIM_OBJECT_PROPERTIES);
    let limits = CodecJsonLimits::default()
        .with_nesting_depth(u64::try_from(MAX_CLAIM_VALUE_DEPTH).map_err(|_| limit)?)
        .with_container_entries(u64::try_from(entries).map_err(|_| limit)?)
        .with_string_bytes(u64::try_from(MAX_CLAIM_STRING_BYTES).map_err(|_| limit)?);
    let decoded = decode(input, Some(&limits)).map_err(|error| {
        use reallyme_codec::json::CodecErrorReason as Reason;
        let reason = match error.reason() {
            Reason::CODEC_ERROR_REASON_CANONICAL_JSON_DUPLICATE_PROPERTY => {
                ClaimsInvalidReason::DuplicateClaimName
            }
            Reason::CODEC_ERROR_REASON_CANONICAL_JSON_ALLOCATION_FAILURE
            | Reason::CODEC_ERROR_REASON_CANONICAL_JSON_ARITHMETIC_OVERFLOW
            | Reason::CODEC_ERROR_REASON_CANONICAL_JSON_DEPTH_LIMIT
            | Reason::CODEC_ERROR_REASON_CANONICAL_JSON_ENTRY_LIMIT
            | Reason::CODEC_ERROR_REASON_CANONICAL_JSON_INPUT_LIMIT
            | Reason::CODEC_ERROR_REASON_CANONICAL_JSON_NODE_LIMIT
            | Reason::CODEC_ERROR_REASON_CANONICAL_JSON_STRING_LIMIT
            | Reason::CODEC_ERROR_REASON_CANONICAL_JSON_TOTAL_STRING_LIMIT
            | Reason::CODEC_ERROR_REASON_CANONICAL_JSON_WORK_LIMIT => {
                ClaimsInvalidReason::ClaimValueLimitExceeded
            }
            _ => ClaimsInvalidReason::InvalidClaimPayloadJson,
        };
        ClaimsError::InvalidInput(reason)
    })?;
    from_decoded(decoded.value.as_option())
}

fn from_decoded(value: Option<&CodecJsonValue>) -> Result<ClaimValue, ClaimsError> {
    let invalid = ClaimsError::InvalidInput(ClaimsInvalidReason::InvalidClaimPayloadJson);
    let limit = ClaimsError::InvalidInput(ClaimsInvalidReason::ClaimValueLimitExceeded);
    match value.and_then(|node| node.kind.as_ref()).ok_or(invalid)? {
        Kind::NullValue(_) => Ok(ClaimValue::Null),
        Kind::BoolValue(value) => Ok(ClaimValue::Boolean(*value)),
        Kind::StringValue(value) => {
            crate::values::validate_string_value(value.as_str())?;
            Ok(ClaimValue::String(value.as_str().to_owned()))
        }
        Kind::NumberText(value) => number_from_lexical(value.as_str()),
        Kind::ArrayValue(array) => {
            if array.values.len() > MAX_CLAIM_ARRAY_ITEMS {
                return Err(limit);
            }
            array
                .values
                .iter()
                .map(|item| from_decoded(Some(item)))
                .collect::<Result<Vec<_>, _>>()
                .map(ClaimValue::Array)
        }
        Kind::ObjectValue(object) => {
            if object.members.len() > MAX_CLAIM_OBJECT_PROPERTIES {
                return Err(limit);
            }
            // Install the wiping owner before copying any names so that a
            // rejected later sibling clears all preceding names and values.
            let mut owner = ClaimValue::Object(BTreeMap::new());
            let ClaimValue::Object(out) = &mut owner else {
                return Err(invalid);
            };
            for member in &object.members {
                let key = member.name.as_str();
                validate_claim_object_key(key)?;
                crate::values::validate_string_value(key)?;
                let child = from_decoded(member.value.as_option())?;
                out.insert(key.to_owned(), child);
            }
            Ok(owner)
        }
    }
}

fn number_from_lexical(text: &str) -> Result<ClaimValue, ClaimsError> {
    let invalid = ClaimsError::InvalidInput(ClaimsInvalidReason::InvalidDecimal);
    if !text.contains(['.', 'E', 'e']) {
        // Never round out-of-range integers into an apparently valid claim.
        if text == "-0" {
            return Err(invalid);
        }
        return if text.starts_with('-') {
            text.parse::<i64>()
                .map(ClaimValue::Signed)
                .map_err(|_| invalid)
        } else {
            text.parse::<u64>()
                .map(ClaimValue::Unsigned)
                .map_err(|_| invalid)
        };
    }
    let mantissa = text.split(['e', 'E']).next().ok_or(invalid)?;
    let digits = significant_digit_count(mantissa);
    if digits > MAX_EXACT_JSON_DECIMAL_SIGNIFICANT_DIGITS {
        return Err(invalid);
    }
    let number = text.parse::<f64>().map_err(|_| invalid)?;
    if number == 0.0 && digits != 0 {
        return Err(invalid);
    }
    decimal_from_json_f64(number)
}

/// Maximum significant decimal digits that survive a round trip through an
/// IEEE 754 binary64 value unchanged (`DBL_DIG`).
const MAX_EXACT_JSON_DECIMAL_SIGNIFICANT_DIGITS: usize = 15;

/// Convert a JSON non-integer number into a canonical fixed-point decimal.
///
/// Check the normalized spelling as well as the original mantissa. A
/// binary64 conversion may introduce extra significant digits.
fn decimal_from_json_f64(value: f64) -> Result<ClaimValue, ClaimsError> {
    if !value.is_finite() {
        return Err(ClaimsError::InvalidInput(
            ClaimsInvalidReason::InvalidDecimal,
        ));
    }
    let lexical = value.to_string();
    if significant_digit_count(lexical.as_str()) > MAX_EXACT_JSON_DECIMAL_SIGNIFICANT_DIGITS {
        return Err(ClaimsError::InvalidInput(
            ClaimsInvalidReason::InvalidDecimal,
        ));
    }
    ClaimDecimal::new(lexical).map(ClaimValue::Decimal)
}

fn significant_digit_count(lexical: &str) -> usize {
    let digits = lexical
        .bytes()
        .filter(u8::is_ascii_digit)
        .skip_while(|digit| *digit == b'0');
    let mut count = 0_usize;
    let mut pending_zeros = 0_usize;
    for digit in digits {
        if digit == b'0' {
            pending_zeros = pending_zeros.saturating_add(1);
        } else {
            count = count.saturating_add(pending_zeros).saturating_add(1);
            pending_zeros = 0;
        }
    }
    count
}

fn validate_claim_object_key(value: &str) -> Result<(), ClaimsError> {
    if !value.is_ascii() {
        return Err(ClaimsError::InvalidInput(
            ClaimsInvalidReason::ConfusableClaimName,
        ));
    }
    if value.is_empty() || value.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(ClaimsError::InvalidInput(
            ClaimsInvalidReason::InvalidClaimPathSegment,
        ));
    }
    Ok(())
}
