// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;

use identity_core_primitives::encode_json::encode_guarded_json_with_limit;

use reallyme_codec::base64url::bytes_to_base64url;
use reallyme_ssi_proto::generated::legacy_credential::{
    CommitmentValueKind, LegacyCommitmentValue,
};
use reallyme_ssi_proto::generated::legacy_json::{
    __buffa::oneof::legacy_json_value::Kind, LegacyJsonValue,
};
use zeroize::Zeroizing;

use crate::{ClaimValue, ClaimsError, ClaimsInvalidReason};

pub(crate) fn encode(value: &ClaimValue, limit: usize) -> Result<Zeroizing<Vec<u8>>, ClaimsError> {
    let message = project(value, limit)?;
    encode_guarded_json_with_limit(&message, limit)
        .map(|bytes| bytes.into_zeroizing())
        .map_err(|_| limit_error())
}

fn project(value: &ClaimValue, limit: usize) -> Result<LegacyCommitmentValue, ClaimsError> {
    // Only closed scalar variants and already projected children reach the
    // writer. All strings are UTF-8 and all map keys are strings.
    let scalar =
        |kind| buffa::json::encode_guarded_json(&LegacyJsonValue::default().with_kind(kind), limit);
    let string = |value: &str| {
        if value.len() > limit {
            return Err(buffa::json::JsonEncodeError::LimitExceeded);
        }
        scalar(Kind::StringValue(value.to_owned().into()))
    };
    let (kind, encoded) = match value {
        ClaimValue::Null => (
            CommitmentValueKind::COMMITMENT_VALUE_KIND_NULL_JSON_NAME,
            scalar(Kind::NullValue(true)),
        ),
        ClaimValue::Boolean(value) => (
            CommitmentValueKind::COMMITMENT_VALUE_KIND_BOOLEAN_JSON_NAME,
            scalar(Kind::BooleanValue(*value)),
        ),
        ClaimValue::String(value) => (
            CommitmentValueKind::COMMITMENT_VALUE_KIND_STRING_JSON_NAME,
            string(value),
        ),
        ClaimValue::Signed(value) => (
            CommitmentValueKind::COMMITMENT_VALUE_KIND_SIGNED_JSON_NAME,
            scalar(Kind::SignedValue(*value)),
        ),
        ClaimValue::Unsigned(value) => (
            CommitmentValueKind::COMMITMENT_VALUE_KIND_UNSIGNED_JSON_NAME,
            scalar(Kind::UnsignedValue(*value)),
        ),
        ClaimValue::Decimal(value) => (
            CommitmentValueKind::COMMITMENT_VALUE_KIND_DECIMAL_JSON_NAME,
            string(value.as_str()),
        ),
        ClaimValue::Bytes(value) => {
            let base64url = bytes_to_base64url(value);
            (
                CommitmentValueKind::COMMITMENT_VALUE_KIND_BYTES_JSON_NAME,
                scalar(Kind::StringValue(base64url.into())),
            )
        }
        ClaimValue::Date(value) => (
            CommitmentValueKind::COMMITMENT_VALUE_KIND_DATE_JSON_NAME,
            string(value.as_str()),
        ),
        ClaimValue::DateTime(value) => (
            CommitmentValueKind::COMMITMENT_VALUE_KIND_DATE_TIME_JSON_NAME,
            string(value.as_str()),
        ),
        ClaimValue::Array(items) => {
            let mut values = Vec::new();
            values
                .try_reserve_exact(items.len())
                .map_err(|_| limit_error())?;
            let mut remaining = limit;
            for item in items {
                values.push(project_child(item, &mut remaining)?);
            }
            (
                CommitmentValueKind::COMMITMENT_VALUE_KIND_ARRAY_JSON_NAME,
                buffa::json::encode_guarded_json_array(&values, limit),
            )
        }
        ClaimValue::Object(items) => {
            let mut values = BTreeMap::new();
            let mut remaining = limit;
            for (key, item) in items {
                remaining = remaining.checked_sub(key.len()).ok_or_else(limit_error)?;
                values.insert(key.as_str(), project_child(item, &mut remaining)?);
            }
            (
                CommitmentValueKind::COMMITMENT_VALUE_KIND_OBJECT_JSON_NAME,
                buffa::json::encode_guarded_json_object(&values, limit),
            )
        }
    };
    let mut value_json = encoded.map_err(|_| limit_error())?;
    Ok(LegacyCommitmentValue::default()
        .with_t(kind.to_owned())
        .with_v(core::mem::take(&mut *value_json)))
}

fn project_child(
    value: &ClaimValue,
    remaining: &mut usize,
) -> Result<LegacyCommitmentValue, ClaimsError> {
    // The payload length is a lower bound for the bytes this child contributes.
    // Charge it before retaining each child so an over-limit tree stays bounded.
    let message = project(value, *remaining)?;
    *remaining = remaining
        .checked_sub(message.v.as_ref().len())
        .ok_or_else(limit_error)?;
    Ok(message)
}

const fn limit_error() -> ClaimsError {
    ClaimsError::InvalidInput(ClaimsInvalidReason::ClaimValueLimitExceeded)
}

#[cfg(test)]
#[path = "encode_claim_value_tests.rs"]
mod tests;
