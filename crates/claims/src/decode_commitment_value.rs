// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;

use reallyme_codec::json::{decode, CodecJsonLimits, CodecJsonValue};
use reallyme_codec_proto::generated::proto::reallyme::codec::v1::codec_json_value::Kind;
use reallyme_ssi_proto::generated::legacy_credential::{
    CommitmentValueKind, LegacyCommitmentValue,
};
use reallyme_ssi_proto::CommitmentJsonValue;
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

include!("generated/decode_commitment_value_operations_api.rs");

fn decode_commitment_value_impl(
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
            let envelope: LegacyCommitmentValue = buffa::DecodeOptions::default()
                .with_max_message_size(CommitmentJsonValue::MAX_BYTES)
                .decode_json_from_slice(bytes)
                .map_err(|_| INVALID_VALUE)?;
            // A nested claim adds a collection and a tagged envelope. Decode
            // the payload once, preserving integer tokens and duplicate checks.
            let depth = MAX_CLAIM_VALUE_DEPTH.checked_mul(2).ok_or(VALUE_LIMIT)?;
            let entries = MAX_CLAIM_OBJECT_PROPERTIES.max(MAX_CLAIM_ARRAY_ITEMS);
            let limits = CodecJsonLimits::default()
                .with_input_bytes(
                    u64::try_from(CommitmentJsonValue::MAX_BYTES).map_err(|_| VALUE_LIMIT)?,
                )
                .with_container_entries(u64::try_from(entries).map_err(|_| VALUE_LIMIT)?)
                .with_nesting_depth(u64::try_from(depth).map_err(|_| VALUE_LIMIT)?);
            let payload = decode(envelope.v.as_ref(), Some(&limits)).map_err(|error| {
                use reallyme_codec::json::CodecErrorReason as Reason;
                match error.reason() {
                    Reason::CODEC_ERROR_REASON_CANONICAL_JSON_DEPTH_LIMIT
                    | Reason::CODEC_ERROR_REASON_CANONICAL_JSON_ENTRY_LIMIT => VALUE_LIMIT,
                    _ => INVALID_VALUE,
                }
            })?;
            let value = decode_tagged(
                envelope.t.as_ref(),
                node_kind(payload.value.as_option())?,
                0,
            )?;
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

fn node_kind(node: Option<&CodecJsonValue>) -> Result<&Kind, ClaimsError> {
    node.and_then(|value| value.kind.as_ref())
        .ok_or(INVALID_VALUE)
}

fn decode_child(node: &CodecJsonValue, depth: usize) -> Result<ClaimValue, ClaimsError> {
    let Kind::ObjectValue(object) = node_kind(Some(node))? else {
        return Err(INVALID_VALUE);
    };
    let [tag, value] = &*object.members else {
        return Err(INVALID_VALUE);
    };
    if tag.name.as_str() != KIND_MEMBER || value.name.as_str() != PAYLOAD_MEMBER {
        return Err(INVALID_VALUE);
    }
    let Kind::StringValue(label) = node_kind(tag.value.as_option())? else {
        return Err(INVALID_VALUE);
    };
    decode_tagged(label.as_str(), node_kind(value.value.as_option())?, depth)
}

fn decode_tagged(tag: &str, value: &Kind, depth: usize) -> Result<ClaimValue, ClaimsError> {
    use CommitmentValueKind as Tag;
    if depth > MAX_CLAIM_VALUE_DEPTH {
        return Err(VALUE_LIMIT);
    }
    match (tag, value) {
        (Tag::COMMITMENT_VALUE_KIND_NULL_JSON_NAME, Kind::NullValue(_)) => Ok(ClaimValue::Null),
        (Tag::COMMITMENT_VALUE_KIND_BOOLEAN_JSON_NAME, Kind::BoolValue(value)) => {
            Ok(ClaimValue::Boolean(*value))
        }
        (Tag::COMMITMENT_VALUE_KIND_STRING_JSON_NAME, Kind::StringValue(text)) => {
            Ok(ClaimValue::String(text.as_str().to_owned()))
        }
        (Tag::COMMITMENT_VALUE_KIND_SIGNED_JSON_NAME, Kind::NumberText(text)) => text
            .as_str()
            .parse()
            .map(ClaimValue::Signed)
            .map_err(|_| INVALID_VALUE),
        (Tag::COMMITMENT_VALUE_KIND_UNSIGNED_JSON_NAME, Kind::NumberText(text)) => text
            .as_str()
            .parse()
            .map(ClaimValue::Unsigned)
            .map_err(|_| INVALID_VALUE),
        (Tag::COMMITMENT_VALUE_KIND_DECIMAL_JSON_NAME, Kind::StringValue(text)) => {
            ClaimDecimal::new(text.as_str().to_owned()).map(ClaimValue::Decimal)
        }
        (Tag::COMMITMENT_VALUE_KIND_BYTES_JSON_NAME, Kind::StringValue(text)) => {
            reallyme_codec::base64url::base64url_to_bytes(text.as_str())
                .map(ClaimValue::Bytes)
                .map_err(|_| INVALID_VALUE)
        }
        (Tag::COMMITMENT_VALUE_KIND_DATE_JSON_NAME, Kind::StringValue(text)) => {
            ClaimDate::new(text.as_str().to_owned()).map(ClaimValue::Date)
        }
        (Tag::COMMITMENT_VALUE_KIND_DATE_TIME_JSON_NAME, Kind::StringValue(text)) => {
            ClaimDateTime::new(text.as_str().to_owned()).map(ClaimValue::DateTime)
        }
        (Tag::COMMITMENT_VALUE_KIND_ARRAY_JSON_NAME, Kind::ArrayValue(children)) => {
            if children.values.len() > MAX_CLAIM_ARRAY_ITEMS {
                return Err(VALUE_LIMIT);
            }
            let next = depth.checked_add(1).ok_or(VALUE_LIMIT)?;
            let mut items = Vec::new();
            items
                .try_reserve_exact(children.values.len())
                .map_err(|_| VALUE_LIMIT)?;
            for child in &children.values {
                items.push(decode_child(child, next)?);
            }
            Ok(ClaimValue::Array(items))
        }
        (Tag::COMMITMENT_VALUE_KIND_OBJECT_JSON_NAME, Kind::ObjectValue(children)) => {
            if children.members.len() > MAX_CLAIM_OBJECT_PROPERTIES {
                return Err(VALUE_LIMIT);
            }
            let next = depth.checked_add(1).ok_or(VALUE_LIMIT)?;
            let mut decoded = ClaimValue::Object(BTreeMap::new());
            if let ClaimValue::Object(members) = &mut decoded {
                for child in &children.members {
                    let item = decode_child(child.value.as_option().ok_or(INVALID_VALUE)?, next)?;
                    members.insert(child.name.as_str().to_owned(), item);
                }
            }
            Ok(decoded)
        }
        _ => Err(INVALID_VALUE),
    }
}
