// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use iri_string::types::UriStr;
use reallyme_codec::json::{self, CodecErrorReason as JsonReason};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use reallyme_ssi_proto::{
    generated::legacy_token_status::TokenStatusListAggregationDocument, GuardedJsonString,
};
use thiserror::Error;
use zeroize::ZeroizeOnDrop;

use super::model::starts_with_json_object;

include!("generated/aggregation_symbols_api.rs");

const MAX_JSON_DEPTH: u64 = 8;
const MAX_JSON_NODES: u64 = 1024;
const MAX_JSON_WORK_BYTES: u64 = 4 * 1024 * 1024;

include!("generated/aggregation_models_api.rs");

include!("generated/aggregation_providers_api.rs");

impl TokenStatusListAggregation {
    fn status_lists_impl(&self) -> impl ExactSizeIterator<Item = &str> {
        self.document
            .status_lists
            .iter()
            .map(GuardedJsonString::as_str)
    }
}

include!("generated/aggregation_operations_api.rs");

fn parse_token_status_list_aggregation_impl(
    body: &[u8],
) -> Result<TokenStatusListAggregation, TokenStatusListAggregationError> {
    use TokenStatusListAggregationError as Error;

    let limits = json::CodecJsonLimits {
        input_bytes: Some(MAX_STATUS_AGGREGATION_BYTES),
        nesting_depth: Some(MAX_JSON_DEPTH),
        nodes: Some(MAX_JSON_NODES),
        container_entries: Some(MAX_STATUS_AGGREGATION_URIS),
        string_bytes: Some(MAX_STATUS_AGGREGATION_URI_BYTES),
        total_string_bytes: Some(MAX_STATUS_AGGREGATION_BYTES),
        work_bytes: Some(MAX_JSON_WORK_BYTES),
    };
    json::decode(body, Some(&limits)).map_err(|error| match error.reason() {
        JsonReason::CODEC_ERROR_REASON_CANONICAL_JSON_DUPLICATE_PROPERTY => Error::DuplicateField,
        JsonReason::CODEC_ERROR_REASON_CANONICAL_JSON_INPUT_LIMIT
        | JsonReason::CODEC_ERROR_REASON_CANONICAL_JSON_DEPTH_LIMIT
        | JsonReason::CODEC_ERROR_REASON_CANONICAL_JSON_NODE_LIMIT
        | JsonReason::CODEC_ERROR_REASON_CANONICAL_JSON_ENTRY_LIMIT
        | JsonReason::CODEC_ERROR_REASON_CANONICAL_JSON_STRING_LIMIT
        | JsonReason::CODEC_ERROR_REASON_CANONICAL_JSON_TOTAL_STRING_LIMIT
        | JsonReason::CODEC_ERROR_REASON_CANONICAL_JSON_WORK_LIMIT => Error::ResourceLimit,
        _ => Error::MalformedDocument,
    })?;
    // The generated Serde projection accepts positional input. Require the
    // IETF object only after Codec has enforced all document limits.
    if !starts_with_json_object(body) {
        return Err(Error::MalformedDocument);
    }
    let document: TokenStatusListAggregationDocument = buffa::DecodeOptions::new()
        .decode_json_from_slice(body)
        .map_err(|_| Error::MalformedDocument)?;
    for reference in document.status_lists.iter() {
        UriStr::new(reference.as_str()).map_err(|_| Error::InvalidUri)?;
    }
    Ok(TokenStatusListAggregation { document })
}

impl From<TokenStatusListAggregationError> for IdentityCoreErrorReason {
    fn from(error: TokenStatusListAggregationError) -> Self {
        match error {
            TokenStatusListAggregationError::MalformedDocument
            | TokenStatusListAggregationError::DuplicateField => {
                Self::IDENTITY_CORE_ERROR_REASON_JSON_BOUNDARY_INVALID_DOCUMENT
            }
            TokenStatusListAggregationError::ResourceLimit => {
                Self::IDENTITY_CORE_ERROR_REASON_RESOURCE_LIMIT_EXCEEDED
            }
            TokenStatusListAggregationError::InvalidUri => {
                Self::IDENTITY_CORE_ERROR_REASON_TOKEN_STATUS_LIST_INVALID_URI
            }
        }
    }
}
