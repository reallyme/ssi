// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use iri_string::types::UriStr;
use reallyme_codec::json::{self, ErrorReason as JsonReason};
use reallyme_ssi_proto::GuardedJsonString;
use serde::{
    de::{Error as _, IgnoredAny, MapAccess, Visitor},
    Deserialize, Deserializer,
};
use thiserror::Error;
use zeroize::ZeroizeOnDrop;

/// Maximum JSON document size for an IETF status-list aggregation.
pub const MAX_STATUS_AGGREGATION_BYTES: u64 = 256 * 1024;
/// Maximum number of URIs read from one aggregation.
pub const MAX_STATUS_AGGREGATION_URIS: u64 = 256;
/// Maximum decoded byte length of one URI.
pub const MAX_STATUS_AGGREGATION_URI_BYTES: u64 = 2_048;

const MAX_JSON_DEPTH: u64 = 8;
const MAX_JSON_NODES: u64 = 1024;
const MAX_JSON_WORK_BYTES: u64 = 4 * 1024 * 1024;

/// A bounded draft-21 aggregation with syntactically valid URI strings.
#[derive(ZeroizeOnDrop)]
pub struct TokenStatusListAggregation {
    status_lists: Vec<GuardedJsonString>,
}

impl TokenStatusListAggregation {
    /// Borrow the original URI spellings in document order.
    ///
    /// Apply retrieval policy to each URI before fetching it. The parser
    /// preserves duplicates in the array, so callers may deduplicate requests.
    pub fn status_lists(&self) -> impl ExactSizeIterator<Item = &str> {
        self.status_lists.iter().map(GuardedJsonString::as_str)
    }
}

/// Failure to read a draft-21 status-list aggregation.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TokenStatusListAggregationError {
    /// The input is not one JSON object with a required array of strings.
    #[error("malformed status list aggregation")]
    MalformedDocument,
    /// A JSON object contains the same decoded field name more than once.
    #[error("duplicate status list aggregation field")]
    DuplicateField,
    /// The document exceeded its input, URI length, or structural limits.
    #[error("status list aggregation exceeds a processing limit")]
    ResourceLimit,
    /// A list reference is not an RFC 3986 URI.
    #[error("invalid status list aggregation URI")]
    InvalidUri,
}

struct AggregationDocument {
    status_lists: Vec<GuardedJsonString>,
}

impl<'de> Deserialize<'de> for AggregationDocument {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        // An explicit map visitor prevents positional arrays from being
        // accepted as Serde's alternate struct representation.
        struct DocumentVisitor;
        impl<'de> Visitor<'de> for DocumentVisitor {
            type Value = AggregationDocument;

            fn expecting(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                formatter.write_str("a status list aggregation object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut status_lists = None;
                while let Some(key) = map.next_key::<GuardedJsonString>()? {
                    match key.as_str() {
                        "status_lists" => status_lists = Some(map.next_value()?),
                        _ => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(AggregationDocument {
                    status_lists: status_lists
                        .ok_or_else(|| A::Error::missing_field("status_lists"))?,
                })
            }
        }

        input.deserialize_map(DocumentVisitor)
    }
}

/// Parse the JSON document defined by Token Status List draft 21, section 9.3.
///
/// The parser checks URI syntax without normalizing the result. Retrieval
/// authorization, scheme and host policy, and verification of each referenced
/// Status List Token remain the caller's responsibility. Extension members are
/// ignored after the bounded JSON decoder validates the entire document.
pub fn parse_token_status_list_aggregation(
    body: &[u8],
) -> Result<TokenStatusListAggregation, TokenStatusListAggregationError> {
    use TokenStatusListAggregationError as Error;

    let limits = json::Limits {
        input_bytes: Some(MAX_STATUS_AGGREGATION_BYTES),
        nesting_depth: Some(MAX_JSON_DEPTH),
        nodes: Some(MAX_JSON_NODES),
        container_entries: Some(MAX_STATUS_AGGREGATION_URIS),
        string_bytes: Some(MAX_STATUS_AGGREGATION_URI_BYTES),
        total_string_bytes: Some(MAX_STATUS_AGGREGATION_BYTES),
        work_bytes: Some(MAX_JSON_WORK_BYTES),
    };
    let document: AggregationDocument =
        json::from_slice(body, Some(&limits)).map_err(|error| match error.reason() {
            JsonReason::CODEC_ERROR_REASON_CANONICAL_JSON_DUPLICATE_PROPERTY => {
                Error::DuplicateField
            }
            JsonReason::CODEC_ERROR_REASON_CANONICAL_JSON_INPUT_LIMIT
            | JsonReason::CODEC_ERROR_REASON_CANONICAL_JSON_DEPTH_LIMIT
            | JsonReason::CODEC_ERROR_REASON_CANONICAL_JSON_NODE_LIMIT
            | JsonReason::CODEC_ERROR_REASON_CANONICAL_JSON_ENTRY_LIMIT
            | JsonReason::CODEC_ERROR_REASON_CANONICAL_JSON_STRING_LIMIT
            | JsonReason::CODEC_ERROR_REASON_CANONICAL_JSON_TOTAL_STRING_LIMIT
            | JsonReason::CODEC_ERROR_REASON_CANONICAL_JSON_WORK_LIMIT => Error::ResourceLimit,
            _ => Error::MalformedDocument,
        })?;
    for reference in &document.status_lists {
        UriStr::new(reference.as_str()).map_err(|_| Error::InvalidUri)?;
    }
    Ok(TokenStatusListAggregation {
        status_lists: document.status_lists,
    })
}
