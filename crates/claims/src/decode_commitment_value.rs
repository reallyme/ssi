// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;

use reallyme_ssi_proto::generated::legacy_credential::{
    CommitmentValueKind, LegacyCommitmentValue,
};
use reallyme_ssi_proto::{CommitmentJsonValue, GuardedJsonString};
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use crate::{
    claim_value_from_json_slice, commitment::encode_typed_commitment_value,
    validate::validate_value_resource_limits, ClaimDate, ClaimDateTime, ClaimDecimal, ClaimValue,
    ClaimsError, ClaimsInvalidReason, CLAIM_COMMITMENT_VALUE_ENCODING, MAX_CLAIM_ARRAY_ITEMS,
    MAX_CLAIM_OBJECT_PROPERTIES, MAX_CLAIM_VALUE_DEPTH, PLAIN_CLAIM_COMMITMENT_VALUE_ENCODING,
    TYPED_CLAIM_COMMITMENT_VALUE_ENCODING,
};

const INVALID_VALUE: ClaimsError =
    ClaimsError::InvalidInput(ClaimsInvalidReason::InvalidClaimPayloadJson);
const VALUE_LIMIT: ClaimsError =
    ClaimsError::InvalidInput(ClaimsInvalidReason::ClaimValueLimitExceeded);

/// Interpret bounded opening bytes using the declared encoding.
///
/// Callers establish signature, opening and release authority separately. The
/// historical shared label yields no value because either issuer could have
/// committed the same JSON object with different semantics.
pub fn decode_commitment_value(
    encoding: &str,
    bytes: &[u8],
) -> Result<Option<ClaimValue>, ClaimsError> {
    if bytes.len() > CommitmentJsonValue::MAX_BYTES {
        return Err(VALUE_LIMIT);
    }
    let value = match encoding {
        CLAIM_COMMITMENT_VALUE_ENCODING => return Ok(None),
        PLAIN_CLAIM_COMMITMENT_VALUE_ENCODING => {
            let json = core::str::from_utf8(bytes).map_err(|_| INVALID_VALUE)?;
            let canonical = Zeroizing::new(
                reallyme_codec::jcs::canonicalize_json_text(json).map_err(|_| INVALID_VALUE)?,
            );
            if canonical.as_bytes() != bytes {
                return Err(INVALID_VALUE);
            }
            claim_value_from_json_slice(bytes)?
        }
        TYPED_CLAIM_COMMITMENT_VALUE_ENCODING => {
            let value = decode_tagged(&parse_json(bytes)?, 0)?;
            validate_value_resource_limits(&value, 0)?;
            // Require the issuer encoding exactly, including canonical member
            // ordering and types. In particular, map parsing can collapse
            // duplicate keys, which cannot round trip to the same bytes.
            if encode_typed_commitment_value(&value, bytes.len())?.as_slice() != bytes {
                return Err(INVALID_VALUE);
            }
            value
        }
        _ => {
            return Err(ClaimsError::InvalidInput(
                ClaimsInvalidReason::UnsupportedCommitmentEncoding,
            ))
        }
    };
    Ok(Some(value))
}

fn decode_tagged(encoded: &LegacyCommitmentValue, depth: usize) -> Result<ClaimValue, ClaimsError> {
    use CommitmentValueKind as Tag;
    if depth > MAX_CLAIM_VALUE_DEPTH {
        return Err(VALUE_LIMIT);
    }
    let bytes = encoded.v.as_ref();
    match encoded.t.as_ref() {
        Tag::COMMITMENT_VALUE_KIND_NULL_JSON_NAME => {
            parse_json::<()>(bytes)?;
            Ok(ClaimValue::Null)
        }
        Tag::COMMITMENT_VALUE_KIND_BOOLEAN_JSON_NAME => parse_json(bytes).map(ClaimValue::Boolean),
        Tag::COMMITMENT_VALUE_KIND_STRING_JSON_NAME => decode_text(bytes).map(ClaimValue::String),
        Tag::COMMITMENT_VALUE_KIND_SIGNED_JSON_NAME => parse_json(bytes).map(ClaimValue::Signed),
        Tag::COMMITMENT_VALUE_KIND_UNSIGNED_JSON_NAME => {
            parse_json(bytes).map(ClaimValue::Unsigned)
        }
        Tag::COMMITMENT_VALUE_KIND_DECIMAL_JSON_NAME => {
            ClaimDecimal::new(decode_text(bytes)?).map(ClaimValue::Decimal)
        }
        Tag::COMMITMENT_VALUE_KIND_BYTES_JSON_NAME => {
            let encoded: GuardedJsonString = parse_json(bytes)?;
            reallyme_codec::base64url::base64url_to_bytes(encoded.as_str())
                .map(ClaimValue::Bytes)
                .map_err(|_| INVALID_VALUE)
        }
        Tag::COMMITMENT_VALUE_KIND_DATE_JSON_NAME => {
            ClaimDate::new(decode_text(bytes)?).map(ClaimValue::Date)
        }
        Tag::COMMITMENT_VALUE_KIND_DATE_TIME_JSON_NAME => {
            ClaimDateTime::new(decode_text(bytes)?).map(ClaimValue::DateTime)
        }
        Tag::COMMITMENT_VALUE_KIND_ARRAY_JSON_NAME => {
            let children: Vec<LegacyCommitmentValue> = parse_json(bytes)?;
            if children.len() > MAX_CLAIM_ARRAY_ITEMS {
                return Err(VALUE_LIMIT);
            }
            let next_depth = depth.checked_add(1).ok_or(VALUE_LIMIT)?;
            children
                .iter()
                .map(|child| decode_tagged(child, next_depth))
                .collect::<Result<_, _>>()
                .map(ClaimValue::Array)
        }
        Tag::COMMITMENT_VALUE_KIND_OBJECT_JSON_NAME => {
            let children: BTreeMap<GuardedJsonString, LegacyCommitmentValue> = parse_json(bytes)?;
            if children.len() > MAX_CLAIM_OBJECT_PROPERTIES {
                return Err(VALUE_LIMIT);
            }
            let next_depth = depth.checked_add(1).ok_or(VALUE_LIMIT)?;
            let mut decoded = ClaimValue::Object(BTreeMap::new());
            if let ClaimValue::Object(members) = &mut decoded {
                for (name, child) in children {
                    let value = decode_tagged(&child, next_depth)?;
                    members.insert(name.as_str().to_owned(), value);
                }
            }
            Ok(decoded)
        }
        _ => Err(INVALID_VALUE),
    }
}

fn decode_text(bytes: &[u8]) -> Result<String, ClaimsError> {
    let text: GuardedJsonString = parse_json(bytes)?;
    Ok(text.as_str().to_owned())
}

fn parse_json<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, ClaimsError> {
    serde_json::from_slice(bytes).map_err(|_| INVALID_VALUE)
}
