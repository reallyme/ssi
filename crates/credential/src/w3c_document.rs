// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use iri_string::types::IriStr;
use reallyme_codec::json::{
    decode, CodecErrorReason as CodecReason, CodecJsonLimits as Limits, JsonError,
};
use reallyme_codec_proto::generated::proto::reallyme::codec::v1::{
    codec_json_value::Kind, CodecJsonObject, CodecJsonValue,
};
use zeroize::Zeroizing;

const MAX_CREDENTIAL_DOCUMENT_BYTES: usize = 1_048_576;
const MAX_JSON_CONTAINER_ENTRIES: u64 = 256;
const MAX_IDENTIFIER_BYTES: usize = 4_096;

#[non_exhaustive]
pub(super) enum W3cJsonReason {
    InvalidDocument,
    ResourceLimit,
}

pub(super) fn with_credential_object<T, E>(
    json: &[u8],
    project: impl FnOnce(&CodecJsonObject) -> Result<T, E>,
) -> Result<T, E>
where
    E: From<W3cJsonReason>,
{
    if json.len() > MAX_CREDENTIAL_DOCUMENT_BYTES {
        return Err(W3cJsonReason::ResourceLimit.into());
    }
    let limits = Limits::default().with_container_entries(MAX_JSON_CONTAINER_ENTRIES);
    let decoded = decode(json, Some(&limits)).map_err(classify_json_failure)?;
    let Some(Kind::ObjectValue(root)) = decoded
        .value
        .as_option()
        .and_then(|value| value.kind.as_ref())
    else {
        return Err(W3cJsonReason::InvalidDocument.into());
    };
    project(root)
}

fn classify_json_failure(error: JsonError) -> W3cJsonReason {
    match error.reason() {
        CodecReason::CODEC_ERROR_REASON_CANONICAL_JSON_ALLOCATION_FAILURE
        | CodecReason::CODEC_ERROR_REASON_CANONICAL_JSON_ARITHMETIC_OVERFLOW
        | CodecReason::CODEC_ERROR_REASON_CANONICAL_JSON_DEPTH_LIMIT
        | CodecReason::CODEC_ERROR_REASON_CANONICAL_JSON_ENTRY_LIMIT
        | CodecReason::CODEC_ERROR_REASON_CANONICAL_JSON_INPUT_LIMIT
        | CodecReason::CODEC_ERROR_REASON_CANONICAL_JSON_NODE_LIMIT
        | CodecReason::CODEC_ERROR_REASON_CANONICAL_JSON_STRING_LIMIT
        | CodecReason::CODEC_ERROR_REASON_CANONICAL_JSON_TOTAL_STRING_LIMIT
        | CodecReason::CODEC_ERROR_REASON_CANONICAL_JSON_WORK_LIMIT => W3cJsonReason::ResourceLimit,
        _ => W3cJsonReason::InvalidDocument,
    }
}

pub(super) fn credential_member<'a>(
    object: &'a CodecJsonObject,
    name: &str,
) -> Option<&'a CodecJsonValue> {
    object
        .members
        .iter()
        .find(|member| member.name.as_str() == name)?
        .value
        .as_option()
}

pub(super) fn is_absolute_identifier(identifier: &str) -> bool {
    if identifier.is_empty()
        || identifier.len() > MAX_IDENTIFIER_BYTES
        || identifier
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
        || IriStr::new(identifier).is_err()
    {
        return false;
    }
    let Ok(url) = url::Url::parse(identifier) else {
        return false;
    };
    // Validate without replacing the original spelling used for comparison.
    let _parsed = Zeroizing::new(String::from(url));
    true
}
