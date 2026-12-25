// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_codec::json::{decode, CodecErrorReason as CodecReason, CodecJsonLimits};
pub(super) use reallyme_ssi_proto::generated::legacy_json::__buffa::oneof::legacy_json_value::Kind;
pub(super) use reallyme_ssi_proto::generated::legacy_json::LegacyJsonObject as StrictObject;
pub(super) use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue as StrictValue;

use super::{CatalogueError, CatalogueErrorReason};

pub(super) const MAX_JSON_BYTES: usize = 1_048_576;
pub(super) const MAX_JSON_DEPTH: usize = 16;
pub(super) const MAX_JSON_ITEMS: usize = 1_024;
pub(super) const MAX_JSON_MEMBERS: usize = 64;
pub(super) const MAX_JSON_STRING_BYTES: usize = 8_192;

fn resource_limit() -> CatalogueError {
    CatalogueError::new(CatalogueErrorReason::ResourceLimitExceeded)
}

fn decode_error(reason: CodecReason) -> CatalogueError {
    match reason {
        CodecReason::CODEC_ERROR_REASON_CANONICAL_JSON_DUPLICATE_PROPERTY => {
            CatalogueError::new(CatalogueErrorReason::DuplicateJsonMember)
        }
        CodecReason::CODEC_ERROR_REASON_CANONICAL_JSON_ALLOCATION_FAILURE
        | CodecReason::CODEC_ERROR_REASON_CANONICAL_JSON_DEPTH_LIMIT
        | CodecReason::CODEC_ERROR_REASON_CANONICAL_JSON_ENTRY_LIMIT
        | CodecReason::CODEC_ERROR_REASON_CANONICAL_JSON_NODE_LIMIT
        | CodecReason::CODEC_ERROR_REASON_CANONICAL_JSON_TOTAL_STRING_LIMIT
        | CodecReason::CODEC_ERROR_REASON_CANONICAL_JSON_STRING_LIMIT
        | CodecReason::CODEC_ERROR_REASON_CANONICAL_JSON_WORK_LIMIT => resource_limit(),
        _ => CatalogueError::new(CatalogueErrorReason::InvalidJson),
    }
}

// Codec already limits depth, string bytes, array width and duplicate names.
// Catalogue restricts objects further and forbids embedded NULs in both
// member names and string values.
fn validate_catalogue_value(value: &StrictValue) -> Result<(), CatalogueError> {
    match value.kind.as_ref() {
        Some(Kind::ObjectValue(object)) => {
            if object.members.len() > MAX_JSON_MEMBERS {
                return Err(resource_limit());
            }
            for member in &object.members {
                if member.name.as_str().contains('\0') {
                    return Err(resource_limit());
                }
                validate_catalogue_value(&member.value)?;
            }
        }
        Some(Kind::ArrayValue(array)) => {
            for item in &array.values {
                validate_catalogue_value(item)?;
            }
        }
        Some(Kind::StringValue(text)) if text.as_str().contains('\0') => {
            return Err(resource_limit())
        }
        None => return Err(CatalogueError::new(CatalogueErrorReason::InvalidJson)),
        _ => {}
    }
    Ok(())
}

pub(super) fn parse_strict(input: &[u8]) -> Result<StrictValue, CatalogueError> {
    if input.is_empty() {
        return Err(CatalogueError::new(CatalogueErrorReason::EmptyInput));
    }
    if input.len() > MAX_JSON_BYTES {
        return Err(CatalogueError::new(
            CatalogueErrorReason::ResourceLimitExceeded,
        ));
    }
    let size = |limit| u64::try_from(limit).map_err(|_| resource_limit());
    let limits = CodecJsonLimits::default()
        .with_input_bytes(size(MAX_JSON_BYTES)?)
        .with_total_string_bytes(size(MAX_JSON_BYTES)?)
        .with_string_bytes(size(MAX_JSON_STRING_BYTES)?)
        .with_nesting_depth(size(MAX_JSON_DEPTH)?)
        .with_container_entries(size(MAX_JSON_ITEMS)?)
        .with_nodes(1_048_576)
        .with_work_bytes(268_435_456);
    let decoded = decode(input, Some(&limits)).map_err(|error| decode_error(error.reason()))?;
    let guarded = StrictValue::try_from(&decoded).map_err(decode_error)?;
    validate_catalogue_value(&guarded)?;
    Ok(guarded)
}
