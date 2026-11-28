// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{collections::BTreeMap, io::ErrorKind};

use reallyme_codec::base64url::bytes_to_base64url;
use reallyme_ssi_proto::generated::legacy_credential::LegacyCommitmentValue;
use serde::Serialize;
use zeroize::Zeroizing;

use crate::{ClaimValue, ClaimsError, ClaimsInvalidReason};

pub(super) fn encode(value: &ClaimValue, limit: usize) -> Result<Zeroizing<Vec<u8>>, ClaimsError> {
    let mut scratch = Zeroizing::new(Vec::new());
    scratch
        .try_reserve_exact(limit)
        .map_err(|_| limit_error())?;
    scratch.resize(limit, 0);
    let message = project(value, &mut scratch)?;
    serialize_json(&message, &mut scratch)
}

fn project(value: &ClaimValue, scratch: &mut [u8]) -> Result<LegacyCommitmentValue, ClaimsError> {
    let (kind, mut value_json) = match value {
        ClaimValue::Null => (reallyme_ssi_proto::generated::legacy_credential::CommitmentValueKind::COMMITMENT_VALUE_KIND_NULL_JSON_NAME, serialize_json(&(), scratch)?),
        ClaimValue::Boolean(value) => (reallyme_ssi_proto::generated::legacy_credential::CommitmentValueKind::COMMITMENT_VALUE_KIND_BOOLEAN_JSON_NAME, serialize_json(value, scratch)?),
        ClaimValue::String(value) => (reallyme_ssi_proto::generated::legacy_credential::CommitmentValueKind::COMMITMENT_VALUE_KIND_STRING_JSON_NAME, serialize_json(value, scratch)?),
        ClaimValue::Signed(value) => (reallyme_ssi_proto::generated::legacy_credential::CommitmentValueKind::COMMITMENT_VALUE_KIND_SIGNED_JSON_NAME, serialize_json(value, scratch)?),
        ClaimValue::Unsigned(value) => (reallyme_ssi_proto::generated::legacy_credential::CommitmentValueKind::COMMITMENT_VALUE_KIND_UNSIGNED_JSON_NAME, serialize_json(value, scratch)?),
        ClaimValue::Decimal(value) => (reallyme_ssi_proto::generated::legacy_credential::CommitmentValueKind::COMMITMENT_VALUE_KIND_DECIMAL_JSON_NAME, serialize_json(value.as_str(), scratch)?),
        ClaimValue::Bytes(value) => {
            let base64url = Zeroizing::new(bytes_to_base64url(value));
            (reallyme_ssi_proto::generated::legacy_credential::CommitmentValueKind::COMMITMENT_VALUE_KIND_BYTES_JSON_NAME, serialize_json(base64url.as_str(), scratch)?)
        }
        ClaimValue::Date(value) => (reallyme_ssi_proto::generated::legacy_credential::CommitmentValueKind::COMMITMENT_VALUE_KIND_DATE_JSON_NAME, serialize_json(value.as_str(), scratch)?),
        ClaimValue::DateTime(value) => (reallyme_ssi_proto::generated::legacy_credential::CommitmentValueKind::COMMITMENT_VALUE_KIND_DATE_TIME_JSON_NAME, serialize_json(value.as_str(), scratch)?),
        ClaimValue::Array(items) => {
            let mut values = Vec::new();
            values
                .try_reserve_exact(items.len())
                .map_err(|_| limit_error())?;
            let mut remaining = scratch.len();
            for item in items {
                values.push(project_child(item, scratch, &mut remaining)?);
            }
            (reallyme_ssi_proto::generated::legacy_credential::CommitmentValueKind::COMMITMENT_VALUE_KIND_ARRAY_JSON_NAME, serialize_json(&values, scratch)?)
        }
        ClaimValue::Object(items) => {
            let mut values = BTreeMap::new();
            let mut remaining = scratch.len();
            for (key, item) in items {
                remaining = remaining.checked_sub(key.len()).ok_or_else(limit_error)?;
                values.insert(key.as_str(), project_child(item, scratch, &mut remaining)?);
            }
            (reallyme_ssi_proto::generated::legacy_credential::CommitmentValueKind::COMMITMENT_VALUE_KIND_OBJECT_JSON_NAME, serialize_json(&values, scratch)?)
        }
    };
    Ok(LegacyCommitmentValue::default()
        .with_t(kind.to_owned())
        .with_v(core::mem::take(&mut *value_json)))
}

fn project_child(
    value: &ClaimValue,
    scratch: &mut [u8],
    remaining: &mut usize,
) -> Result<LegacyCommitmentValue, ClaimsError> {
    // The payload length is a lower bound for the bytes this child contributes.
    // Charge it before retaining each child so an over-limit tree stays bounded.
    let available = scratch.get_mut(..*remaining).ok_or_else(limit_error)?;
    let message = project(value, available)?;
    *remaining = remaining
        .checked_sub(message.v.as_ref().len())
        .ok_or_else(limit_error)?;
    Ok(message)
}

fn serialize_json<T: Serialize + ?Sized>(
    value: &T,
    scratch: &mut [u8],
) -> Result<Zeroizing<Vec<u8>>, ClaimsError> {
    let capacity = scratch.len();
    let mut remaining = &mut *scratch;
    serde_json::to_writer(&mut remaining, value).map_err(|error| {
        if error.io_error_kind() == Some(ErrorKind::WriteZero) {
            limit_error()
        } else {
            encoding_error()
        }
    })?;
    let len = capacity
        .checked_sub(remaining.len())
        .ok_or_else(limit_error)?;
    let encoded = scratch.get(..len).ok_or_else(limit_error)?;
    let mut result = Zeroizing::new(Vec::new());
    result.try_reserve_exact(len).map_err(|_| limit_error())?;
    result.extend_from_slice(encoded);
    Ok(result)
}

const fn limit_error() -> ClaimsError {
    ClaimsError::InvalidInput(ClaimsInvalidReason::ClaimValueLimitExceeded)
}

const fn encoding_error() -> ClaimsError {
    ClaimsError::InvalidInput(ClaimsInvalidReason::InvalidClaimPayloadJson)
}

#[cfg(test)]
#[path = "encode_claim_value_tests.rs"]
mod tests;
