// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Structural admission before typed JWT or metadata deserialization.

use reallyme_codec::json::{decode, CodecJsonLimits};

use crate::error::{OauthError, OauthResult, Reason};
use crate::validation::MAX_JSON_BYTES;

const MAX_JWT_JSON_DEPTH: u64 = 32;
const MAX_JWT_JSON_CONTAINER_ITEMS: u64 = 256;

/// RFC 8725 §2.6 requires an unambiguous interpretation of the signed
/// bytes. Codec compares decoded keys at every level and wipes the temporary
/// graph. Signature verification still uses the original compact segments.
pub(crate) fn validate_strict_json(input: &[u8]) -> OauthResult<()> {
    let bytes = u64::try_from(MAX_JSON_BYTES).map_err(|_| OauthError::new(Reason::InvalidJson))?;
    let limits = CodecJsonLimits::default()
        .with_input_bytes(bytes)
        .with_string_bytes(bytes)
        .with_total_string_bytes(bytes)
        .with_nesting_depth(MAX_JWT_JSON_DEPTH)
        .with_container_entries(MAX_JWT_JSON_CONTAINER_ITEMS);
    decode(input, Some(&limits))
        .map(drop)
        .map_err(|_| OauthError::new(Reason::InvalidJson))
}

#[cfg(test)]
#[path = "strict_json_tests.rs"]
mod tests;
